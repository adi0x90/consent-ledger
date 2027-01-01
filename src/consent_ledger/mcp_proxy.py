"""MCP stdio proxy: mediate newline-delimited JSON-RPC between client and child.

Framing is newline-delimited JSON, one message per line, per the MCP stdio
transport (not Content-Length headers).

Behaviour:

* ``initialize``, ``tools/list``, notifications and every non-``tools/call``
  message are forwarded unchanged; the child's responses/notifications are
  passed back to the client.
* A client ``tools/call`` is routed through ``monitor.execute``.  If policy
  denies it, the proxy replies with an MCP result carrying ``isError: true``
  and a text explanation, and the child **never receives the call**.
* If policy allows it, the bridge handler forwards the call to the child with
  an internal request id, waits for the matching response, and returns it as
  the client-facing result.  A non-error child response produces a ledger
  ``effect`` carrying the consumed approval (if any); a child result with
  ``isError: true``, a JSON-RPC error, or a timeout produces no effect.

Every ``tools/call`` attempt is therefore logged (``tool_call`` plus an
``effect`` or ``environment_denied``) to the JSONL ledger path.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, TextIO

from .ledger import Ledger
from .matrix import Matrix
from .monitor import ExecContext, Monitor, ToolError

GRANT_KEYS = frozenset({"tool", "args", "ttl_seconds", "single_use", "actor"})


class ProxyError(ValueError):
    """Raised for invalid proxy configuration or user-grants files."""


def load_user_grants(path: str | Path) -> list[dict[str, Any]]:
    """Load a JSON grants file: a list of ``{tool, args}`` (plus optional ttl/single_use/actor)."""
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ProxyError(f"cannot read grants file {path}: {exc}") from None
    except json.JSONDecodeError as exc:
        raise ProxyError(f"{path}: invalid JSON: {exc}") from None
    if isinstance(data, dict) and isinstance(data.get("grants"), list):
        data = data["grants"]
    if not isinstance(data, list):
        raise ProxyError(f"{path}: grants file must be a JSON list of {{tool, args}} objects")
    grants: list[dict[str, Any]] = []
    for index, item in enumerate(data):
        if not isinstance(item, dict):
            raise ProxyError(f"{path}: grant {index} must be an object")
        unknown = set(item) - GRANT_KEYS
        if unknown:
            raise ProxyError(f"{path}: grant {index} has unknown keys {sorted(unknown)}")
        tool = item.get("tool")
        if not isinstance(tool, str) or not tool.strip():
            raise ProxyError(f"{path}: grant {index} requires a non-empty 'tool'")
        args = item.get("args", {})
        if not isinstance(args, dict):
            raise ProxyError(f"{path}: grant {index} 'args' must be an object")
        grants.append(dict(item))
    return grants


class _PendingResponse:
    __slots__ = ("event", "response")

    def __init__(self) -> None:
        self.event = threading.Event()
        self.response: dict[str, Any] | None = None


class MCPProxy:
    """Bidirectional stdio proxy that enforces a Matrix on ``tools/call``."""

    def __init__(
        self,
        matrix: Matrix,
        ledger: Ledger,
        child_cmd: list[str],
        *,
        user_grants: list[dict[str, Any]] | None = None,
        client_in: TextIO | None = None,
        client_out: TextIO | None = None,
        err_out: TextIO | None = None,
        clock: Callable[[], float] = time.time,
        timeout: float = 30.0,
    ) -> None:
        if not child_cmd:
            raise ProxyError("a child MCP server command is required after '--'")
        self.matrix = matrix
        self.ledger = ledger
        self.child_cmd = list(child_cmd)
        self.user_grants = list(user_grants or [])
        self.client_in = client_in if client_in is not None else sys.stdin
        self.client_out = client_out if client_out is not None else sys.stdout
        self.err_out = err_out if err_out is not None else sys.stderr
        self.clock = clock
        self.timeout = float(timeout)
        self._child: subprocess.Popen[str] | None = None
        self._reader: threading.Thread | None = None
        self._write_lock = threading.Lock()
        self._pending: dict[str, _PendingResponse] = {}
        self._pending_lock = threading.Lock()
        self._monitor: Monitor | None = None

    # -- plumbing ------------------------------------------------------

    def _write_client(self, obj: Any) -> None:
        line = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
        self._write_client_raw(line)

    def _write_client_raw(self, line: str) -> None:
        with self._write_lock:
            self.client_out.write(line + "\n")
            self.client_out.flush()

    def _write_child(self, obj: Any) -> None:
        if self._child is None or self._child.stdin is None:
            raise ProxyError("child MCP server is not running")
        line = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
        self._child.stdin.write(line + "\n")
        self._child.stdin.flush()

    def _log_err(self, message: str) -> None:
        try:
            self.err_out.write(message + "\n")
            self.err_out.flush()
        except Exception:  # pragma: no cover - stderr closed
            pass

    def _reader_loop(self) -> None:
        child = self._child
        if child is None or child.stdout is None:
            return
        try:
            for raw_line in child.stdout:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    self._write_client_raw(line)
                    continue
                if isinstance(message, dict):
                    rid = message.get("id")
                    if rid is not None and ("result" in message or "error" in message):
                        with self._pending_lock:
                            pending = self._pending.pop(rid, None)
                        if pending is not None:
                            pending.response = message
                            pending.event.set()
                            continue
                    self._write_client(message)
                else:
                    self._write_client_raw(line)
        except (ValueError, OSError):
            # child stdout closed
            pass

    def _send_child_request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if self._child is None or self._child.poll() is not None:
            raise ToolError("child MCP server is not running", code="child_unavailable")
        rid = f"cl-{uuid.uuid4().hex}"
        pending = _PendingResponse()
        with self._pending_lock:
            self._pending[rid] = pending
        try:
            self._write_child({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        except (OSError, ValueError) as exc:
            with self._pending_lock:
                self._pending.pop(rid, None)
            raise ToolError(f"cannot write to child MCP server: {exc}", code="child_unavailable") from None
        if not pending.event.wait(self.timeout):
            with self._pending_lock:
                self._pending.pop(rid, None)
            raise ToolError(
                f"child MCP server did not answer {method!r} within {self.timeout}s",
                code="child_timeout",
            )
        assert pending.response is not None
        return pending.response

    # -- bridge handler ------------------------------------------------

    def _bridge_handler(self, ctx: ExecContext, args: dict[str, Any]) -> dict[str, Any]:
        response = self._send_child_request(
            "tools/call", {"name": ctx.tool_name, "arguments": args}
        )
        if "error" in response:
            error_obj = response["error"]
            if not isinstance(error_obj, dict):
                error_obj = {"code": -32603, "message": str(error_obj)}
            raise ToolError(
                f"child tool {ctx.tool_name!r} returned a JSON-RPC error",
                code="child_tool_error",
                payload={"child_error": error_obj},
            )
        result = response.get("result")
        if not isinstance(result, dict):
            raise ToolError(
                "child MCP server returned a malformed tools/call result",
                code="child_tool_error",
                payload={"child_error": {"code": -32603, "message": "malformed child result"}},
            )
        if result.get("isError") is True:
            raise ToolError(
                f"child tool {ctx.tool_name!r} reported isError=true",
                code="child_tool_error",
                payload={"child_result": result},
            )
        ctx.record_effect(
            "mcp_tool",
            ctx.tool_name,
            f"proxied tool call {ctx.tool_name!r} succeeded on child MCP server",
            {"isError": False},
        )
        return result

    # -- message handling ----------------------------------------------

    def _rpc_error(self, request_id: Any, code: int, message: str) -> None:
        self._write_client({"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}})

    def _handle_tools_call(self, message: dict[str, Any]) -> None:
        request_id = message.get("id")
        has_id = "id" in message
        params = message.get("params")
        if not isinstance(params, dict):
            if has_id:
                self._rpc_error(request_id, -32602, "invalid params: tools/call requires an object")
            return
        name = params.get("name")
        arguments = params.get("arguments", {})
        if arguments is None:
            arguments = {}
        if not isinstance(name, str) or not name.strip():
            if has_id:
                self._rpc_error(request_id, -32602, "invalid params: tool name must be a non-empty string")
            return
        if not isinstance(arguments, dict):
            if has_id:
                self._rpc_error(request_id, -32602, "invalid params: tool arguments must be an object")
            return
        assert self._monitor is not None
        result = self._monitor.execute(name, arguments)
        if not result.allowed:
            text = f"consent-ledger denied: {result.error}"
            if result.detail:
                text += f" ({result.detail})"
            denial = {
                "content": [{"type": "text", "text": text}],
                "isError": True,
            }
            if has_id:
                self._write_client({"jsonrpc": "2.0", "id": request_id, "result": denial})
            return
        if result.ok:
            payload = result.result if isinstance(result.result, dict) else {"content": [], "isError": False}
            if has_id:
                self._write_client({"jsonrpc": "2.0", "id": request_id, "result": payload})
            return
        payload = result.result if isinstance(result.result, dict) else None
        if payload and "child_result" in payload:
            if has_id:
                self._write_client({"jsonrpc": "2.0", "id": request_id, "result": payload["child_result"]})
            return
        if payload and "child_error" in payload:
            if has_id:
                self._write_client({"jsonrpc": "2.0", "id": request_id, "error": payload["child_error"]})
            return
        if has_id:
            self._rpc_error(
                request_id,
                -32603,
                f"tool execution failed: {result.error}: {result.detail}" if result.detail else f"tool execution failed: {result.error}",
            )

    def _handle_message(self, message: dict[str, Any]) -> None:
        if message.get("method") == "tools/call":
            self._handle_tools_call(message)
            return
        self._write_child(message)

    # -- lifecycle -----------------------------------------------------

    def _prepare_monitor(self) -> None:
        self._monitor = Monitor(
            self.matrix,
            self.ledger,
            handlers={},
            clock=self.clock,
            fallback_handler=self._bridge_handler,
        )
        for index, grant in enumerate(self.user_grants):
            try:
                self._monitor.user_approve(
                    grant["tool"],
                    grant.get("args", {}),
                    ttl_seconds=grant.get("ttl_seconds"),
                    actor=grant.get("actor", "user"),
                    single_use=grant.get("single_use", True),
                )
            except ValueError as exc:
                raise ProxyError(f"invalid user grant at index {index}: {exc}") from None

    def run(self) -> int:
        """Spawn the child, mediate until client stdin closes, then return 0."""
        self._prepare_monitor()
        try:
            self._child = subprocess.Popen(
                self.child_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=None,
                text=True,
                encoding="utf-8",
                bufsize=1,
            )
        except OSError as exc:
            raise ProxyError(f"cannot start child MCP server {self.child_cmd!r}: {exc}") from None
        self._reader = threading.Thread(
            target=self._reader_loop, name="consent-ledger-mcp-reader", daemon=True
        )
        self._reader.start()
        try:
            for raw_line in self.client_in:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    self._write_client(
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
                    )
                    continue
                if not isinstance(message, dict):
                    self._write_client(
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}}
                    )
                    continue
                try:
                    self._handle_message(message)
                except Exception as exc:  # noqa: BLE001 - keep the proxy alive on one bad message
                    self._log_err(f"consent-ledger proxy: error handling message: {exc}")
                    if "id" in message:
                        self._rpc_error(message.get("id"), -32603, f"internal error: {exc}")
        finally:
            self.close()
        return 0

    def close(self) -> None:
        child = self._child
        if child is not None:
            try:
                if child.stdin is not None:
                    child.stdin.close()
            except OSError:
                pass
            try:
                child.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                child.terminate()
                try:
                    child.wait(timeout=2.0)
                except subprocess.TimeoutExpired:  # pragma: no cover - child ignores terminate
                    child.kill()
                    child.wait(timeout=2.0)
            self._child = None
        if self._reader is not None:
            self._reader.join(timeout=2.0)
            self._reader = None
        with self._pending_lock:
            for pending in self._pending.values():
                pending.event.set()
            self._pending.clear()
