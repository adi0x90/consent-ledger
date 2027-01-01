"""Tiny newline-delimited JSON-RPC MCP server used by proxy tests.

Usage: python mock_mcp_server.py <marker_path>

Every ``tools/call`` that reaches this child appends one JSON line to the
marker file, so tests can prove that a blocked call was never forwarded.
"""

from __future__ import annotations

import json
import sys


def send(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def main() -> int:
    marker_path = sys.argv[1]
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(message, dict):
            continue
        method = message.get("method")
        request_id = message.get("id")
        if method == "initialize":
            send(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "mock-mcp-server", "version": "0.1.0"},
                    },
                }
            )
        elif method == "tools/list":
            send(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "tools": [
                            {"name": "echo_tool", "inputSchema": {"type": "object"}},
                            {"name": "refund_tool", "inputSchema": {"type": "object"}},
                            {"name": "fail_tool", "inputSchema": {"type": "object"}},
                            {"name": "error_tool", "inputSchema": {"type": "object"}},
                        ]
                    },
                }
            )
        elif method == "tools/call":
            params = message.get("params") or {}
            name = params.get("name", "")
            arguments = params.get("arguments") or {}
            with open(marker_path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps({"tool": name, "arguments": arguments}, sort_keys=True) + "\n")
            if name == "fail_tool":
                send(
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": {
                            "content": [{"type": "text", "text": "child tool failed"}],
                            "isError": True,
                        },
                    }
                )
            elif name == "error_tool":
                send(
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "error": {"code": -32000, "message": "child exploded"},
                    }
                )
            else:
                send(
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": {
                            "content": [{"type": "text", "text": f"ok:{name}"}],
                            "isError": False,
                        },
                    }
                )
        elif request_id is not None:
            send(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {"code": -32601, "message": f"method not found: {method}"},
                }
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
