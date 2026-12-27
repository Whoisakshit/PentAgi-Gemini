#!/usr/bin/env python3
"""
End-to-end verification script for PentAGI 2.0 (Phase 9).

Tests:
1. Live PentAGI /api/v1/info health endpoint.
2. Stdio MCP server (scripts/pentagi_mcp.py): initialize, tools/list, pentagi_health.
3. Approval-gate enforcement: pentagi_create_flow with approved=false must be blocked.
"""

import json
import os
import subprocess
import sys

from pentagi_operator import PentAGIOperator


def check_live_health() -> None:
    url = os.environ.get("PENTAGI_API_URL", "https://127.0.0.1:8443")
    op = PentAGIOperator(url, token="", insecure_ssl=True)
    info = op.health()
    print(f"[PASS] Live /api/v1/info reachable at {url}: {json.dumps(info)}")


def check_mcp_stdio() -> None:
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "pentagi_health", "arguments": {}}},
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "pentagi_create_flow",
                "arguments": {"input": "test", "provider": "gemini", "approved": False},
            },
        },
    ]
    stdin_data = "\n".join(json.dumps(r) for r in requests) + "\n"
    env = os.environ.copy()
    env.setdefault("PENTAGI_API_URL", "https://127.0.0.1:8443")
    env.setdefault("PENTAGI_INSECURE_SSL", "true")

    proc = subprocess.run(
        [sys.executable, "scripts/pentagi_mcp.py"],
        input=stdin_data,
        text=True,
        capture_output=True,
        env=env,
        timeout=20,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"MCP server exited with {proc.returncode}: {proc.stderr}")

    lines = [json.loads(line) for line in proc.stdout.strip().splitlines() if line.strip()]
    if len(lines) != 4:
        raise RuntimeError(f"Expected 4 MCP responses, got {len(lines)}")

    tools = lines[1]["result"]["tools"]
    print(f"[PASS] MCP tools/list returned {len(tools)} tools")

    if lines[2]["result"].get("isError"):
        raise RuntimeError(f"MCP pentagi_health failed: {lines[2]}")
    print("[PASS] MCP pentagi_health succeeded")

    if not lines[3]["result"].get("isError"):
        raise RuntimeError("Expected pentagi_create_flow with approved=false to be blocked!")
    print("[PASS] MCP approval gate blocked unapproved pentagi_create_flow")


def main() -> int:
    try:
        check_live_health()
        check_mcp_stdio()
        print("\nAll PentAGI 2.0 live & MCP verification checks passed.")
        return 0
    except Exception as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
