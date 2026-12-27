#!/usr/bin/env python3
"""
PentAGI Operator CLI for Antigravity (Phase 3).

Wraps verified PentAGI REST endpoints under /api/v1 using Bearer token auth.
Read-only inspection commands run directly; mutating / intrusive assessment
actions require explicit authorization (--approve).
"""

import argparse
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from typing import Any, Optional


class PentAGIOperator:
    def __init__(self, base_url: str, token: str, insecure_ssl: bool = False) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.ssl_ctx = ssl.create_default_context()
        if insecure_ssl:
            self.ssl_ctx.check_hostname = False
            self.ssl_ctx.verify_mode = ssl.CERT_NONE

    def request(self, method: str, path: str, payload: Optional[dict[str, Any]] = None) -> Any:
        url = f"{self.base_url}/api/v1{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if data is not None:
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, context=self.ssl_ctx, timeout=30) as resp:
                body = resp.read().decode("utf-8")
                return json.loads(body) if body else {}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code} on {method} {path}: {err_body}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Connection error on {method} {path}: {exc.reason}") from exc

    def health(self) -> Any:
        return self.request("GET", "/info")

    def list_flows(self, page: int = 1, page_size: int = 50) -> Any:
        return self.request("GET", f"/flows/?page={page}&pageSize={page_size}&type=init")

    def get_flow(self, flow_id: int) -> Any:
        return self.request("GET", f"/flows/{flow_id}")

    def get_tasks(self, flow_id: int, page: int = 1, page_size: int = 50) -> Any:
        return self.request("GET", f"/flows/{flow_id}/tasks/?page={page}&pageSize={page_size}&type=init")

    def get_assessment(self, flow_id: int) -> Any:
        return self.request("GET", f"/flows/{flow_id}/assessment/")

    def get_logs(self, flow_id: int, kind: str, page: int = 1, page_size: int = 50) -> Any:
        endpoint_map = {
            "agent": f"/flows/{flow_id}/agentlogs/?page={page}&pageSize={page_size}&type=init",
            "term": f"/flows/{flow_id}/termlogs/?page={page}&pageSize={page_size}&type=init",
            "msg": f"/flows/{flow_id}/msglogs/?page={page}&pageSize={page_size}&type=init",
        }
        if kind not in endpoint_map:
            raise ValueError(f"Unsupported log kind: {kind}")
        return self.request("GET", endpoint_map[kind])

    def list_providers(self) -> Any:
        return self.request("GET", "/providers/")

    def get_settings(self) -> Any:
        return self.request("GET", "/settings/")

    def create_flow(self, input_text: str, model_provider: str, model: str = "") -> Any:
        payload: dict[str, Any] = {
            "input": input_text,
            "provider": model_provider,
        }
        return self.request("POST", "/flows/", payload)


def main() -> int:
    parser = argparse.ArgumentParser(description="PentAGI Operator CLI (Phase 3)")
    parser.add_argument(
        "--url",
        default=os.environ.get("PENTAGI_API_URL", "https://127.0.0.1:8443"),
        help="PentAGI base URL (default: env PENTAGI_API_URL or https://localhost:8443)",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        default=os.environ.get("PENTAGI_INSECURE_SSL", "").lower() in ("1", "true", "yes"),
        help="Skip TLS certificate verification for self-signed local certs",
    )

    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("health", help="Check PentAGI /api/v1/info")
    sub.add_parser("flows", help="List flows")

    p_flow = sub.add_parser("flow", help="Get flow details")
    p_flow.add_argument("flow_id", type=int)

    p_tasks = sub.add_parser("tasks", help="List tasks for a flow")
    p_tasks.add_argument("flow_id", type=int)

    p_assess = sub.add_parser("assessment", help="Fetch validated findings, assets, and markdown report")
    p_assess.add_argument("flow_id", type=int)

    p_logs = sub.add_parser("logs", help="Fetch logs for a flow")
    p_logs.add_argument("flow_id", type=int)
    p_logs.add_argument("--kind", choices=["agent", "term", "msg"], default="agent")

    sub.add_parser("providers", help="List configured LLM providers")
    sub.add_parser("settings", help="View current PentAGI settings")

    p_create = sub.add_parser("create-flow", help="Create a new assessment flow (requires --approve)")
    p_create.add_argument("--input", required=True, help="Assessment scope / instructions")
    p_create.add_argument("--provider", required=True, help="Provider name (e.g. gemini)")
    p_create.add_argument("--model", default="", help="Optional model override")
    p_create.add_argument(
        "--approve",
        action="store_true",
        help="Explicit authorization gate required before starting an assessment",
    )

    args = parser.parse_args()
    token = os.environ.get("PENTAGI_API_TOKEN", "")
    if args.cmd != "health" and not token:
        print("Error: PENTAGI_API_TOKEN environment variable is required.", file=sys.stderr)
        return 2

    op = PentAGIOperator(args.url, token, insecure_ssl=args.insecure)

    try:
        if args.cmd == "health":
            result = op.health()
        elif args.cmd == "flows":
            result = op.list_flows()
        elif args.cmd == "flow":
            result = op.get_flow(args.flow_id)
        elif args.cmd == "tasks":
            result = op.get_tasks(args.flow_id)
        elif args.cmd == "assessment":
            result = op.get_assessment(args.flow_id)
        elif args.cmd == "logs":
            result = op.get_logs(args.flow_id, args.kind)
        elif args.cmd == "providers":
            result = op.list_providers()
        elif args.cmd == "settings":
            result = op.get_settings()
        elif args.cmd == "create-flow":
            if not args.approve:
                print(
                    "Blocked: create-flow requires explicit authorization (--approve).",
                    file=sys.stderr,
                )
                return 3
            result = op.create_flow(args.input, args.provider, args.model)
        else:
            parser.print_help()
            return 1

        print(json.dumps(result, indent=2))
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
