#!/usr/bin/env python3
"""
PentAGI MCP Server (stdio JSON-RPC 2.0) for Antigravity (Phase 7 / Milestone D).

Wraps PentAGIOperator over verified /api/v1 endpoints with an explicit
human-approval gate (`approved: true`) on mutating assessment actions.
"""

import json
import os
import sys
from typing import Any

from pentagi_operator import PentAGIOperator

TOOLS = [
    {
        "name": "pentagi_health",
        "description": "Check PentAGI server health and version info (read-only).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "pentagi_list_flows",
        "description": "List all PentAGI assessment flows (read-only).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "pentagi_get_flow",
        "description": "Get details for a specific PentAGI flow (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {"flow_id": {"type": "integer"}},
            "required": ["flow_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "pentagi_get_tasks",
        "description": "List tasks for a PentAGI flow (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {"flow_id": {"type": "integer"}},
            "required": ["flow_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "pentagi_get_assessment",
        "description": "Fetch validated findings, discovered assets, and Markdown report for a flow (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {"flow_id": {"type": "integer"}},
            "required": ["flow_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "pentagi_get_logs",
        "description": "Fetch agent, terminal, or message logs for a PentAGI flow (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "flow_id": {"type": "integer"},
                "kind": {"type": "string", "enum": ["agent", "term", "msg"], "default": "agent"},
            },
            "required": ["flow_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "pentagi_list_providers",
        "description": "List configured LLM providers in PentAGI (read-only).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "pentagi_create_flow",
        "description": "Create an authorized assessment flow. Requires explicit approved=true.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "input": {"type": "string", "description": "Authorized assessment scope/instructions"},
                "provider": {"type": "string", "description": "Provider name (e.g. gemini)"},
                "model": {"type": "string", "description": "Optional model override"},
                "approved": {"type": "boolean", "description": "Must be true for human-approved execution"},
            },
            "required": ["input", "provider", "approved"],
            "additionalProperties": False,
        },
    },
]


def make_operator() -> PentAGIOperator:
    base_url = os.environ.get("PENTAGI_API_URL", "https://127.0.0.1:8443")
    token = os.environ.get("PENTAGI_API_TOKEN", "")
    insecure = os.environ.get("PENTAGI_INSECURE_SSL", "").lower() in ("1", "true", "yes")
    return PentAGIOperator(base_url, token, insecure_ssl=insecure)


def call_tool(name: str, args: dict[str, Any]) -> Any:
    op = make_operator()
    if name == "pentagi_health":
        return op.health()
    if name == "pentagi_list_flows":
        return op.list_flows()
    if name == "pentagi_get_flow":
        return op.get_flow(int(args["flow_id"]))
    if name == "pentagi_get_tasks":
        return op.get_tasks(int(args["flow_id"]))
    if name == "pentagi_get_assessment":
        return op.get_assessment(int(args["flow_id"]))
    if name == "pentagi_get_logs":
        return op.get_logs(int(args["flow_id"]), str(args.get("kind", "agent")))
    if name == "pentagi_list_providers":
        return op.list_providers()
    if name == "pentagi_create_flow":
        if args.get("approved") is not True:
            raise PermissionError("Explicit human approval (approved=true) is required to start an assessment.")
        return op.create_flow(str(args["input"]), str(args["provider"]), str(args.get("model", "")))
    raise ValueError(f"Unknown tool: {name}")


def send_response(msg_id: Any, result: Any = None, error: dict[str, Any] | None = None) -> None:
    payload: dict[str, Any] = {"jsonrpc": "2.0", "id": msg_id}
    if error is not None:
        payload["error"] = error
    else:
        payload["result"] = result
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def main() -> int:
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue

        msg_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        if method == "initialize":
            send_response(
                msg_id,
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "pentagi-operator-mcp", "version": "0.1.0"},
                },
            )
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            send_response(msg_id, {"tools": TOOLS})
        elif method == "tools/call":
            tool_name = params.get("name", "")
            tool_args = params.get("arguments") or {}
            try:
                data = call_tool(tool_name, tool_args)
                send_response(
                    msg_id,
                    {"content": [{"type": "text", "text": json.dumps(data, indent=2)}]},
                )
            except Exception as exc:
                send_response(
                    msg_id,
                    {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True,
                    },
                )
        elif msg_id is not None:
            send_response(msg_id, error={"code": -32601, "message": f"Method not found: {method}"})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
