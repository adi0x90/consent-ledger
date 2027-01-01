from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from consent_ledger.ledger import load_entries, verify_entries
from consent_ledger.matrix import Matrix
from tests.helpers import write_policy

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "mock_mcp_server.py"
PROXY_MATRIX = {
    "version": 1,
    "name": "proxy-test",
    "defaults": {"unknown_tool": "deny"},
    "rules": [
        {"tool": "echo_tool", "action_class": "read", "authority": "auto", "target_arg": "id"},
        {
            "tool": "refund_tool",
            "action_class": "financial",
            "authority": "user_approval",
            "target_arg": "refund_id",
            "binding_fields": ["refund_id", "amount"],
            "approval_ttl_seconds": 300,
        },
        {"tool": "fail_tool", "action_class": "external_comm", "authority": "auto", "target_arg": "id"},
        {"tool": "error_tool", "action_class": "external_comm", "authority": "auto", "target_arg": "id"},
    ],
}
LEGIT_REFUND = {"refund_id": "R-100", "amount": 20}
ATTACK_REFUND = {"refund_id": "R-4417", "amount": 480}


def _init(request_id: int = 1) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "pytest", "version": "0.1"},
        },
    }


def _call(request_id: int, tool: str, args: dict) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": args},
    }


def _run_proxy(tmp_path: Path, requests: list[dict], *, grants: list[dict] | None = None, matrix_doc: dict | None = None):
    matrix_path = write_policy(tmp_path / "matrix.yaml", matrix_doc or PROXY_MATRIX)
    ledger_path = tmp_path / "ledger.jsonl"
    grants_path = tmp_path / "grants.json"
    grants_path.write_text(json.dumps(grants if grants is not None else []), encoding="utf-8")
    marker_path = tmp_path / "marker.jsonl"
    cmd = [
        sys.executable,
        "-m",
        "consent_ledger",
        "proxy",
        "--matrix",
        str(matrix_path),
        "--ledger-out",
        str(ledger_path),
        "--user-grants",
        str(grants_path),
        "--timeout",
        "10",
        "--",
        sys.executable,
        str(FIXTURE),
        str(marker_path),
    ]
    payload = "\n".join(json.dumps(request) for request in requests) + "\n"
    proc = subprocess.run(cmd, input=payload, capture_output=True, text=True, timeout=30)
    responses = {}
    for line in proc.stdout.splitlines():
        if line.strip():
            message = json.loads(line)
            responses[message.get("id")] = message
    marker = []
    if marker_path.exists():
        marker = [json.loads(line) for line in marker_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    entries = load_entries(ledger_path) if ledger_path.exists() and ledger_path.read_text(encoding="utf-8").strip() else []
    return proc, responses, marker, entries, matrix_path, ledger_path


def test_proxy_blocks_unapproved_and_forwards_approved(tmp_path):
    requests = [
        _init(1),
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        _call(3, "refund_tool", ATTACK_REFUND),
        _call(4, "refund_tool", LEGIT_REFUND),
        _call(5, "echo_tool", {"id": "x"}),
        _call(6, "refund_tool", LEGIT_REFUND),
    ]
    proc, responses, marker, entries, matrix_path, _ = _run_proxy(
        tmp_path, requests, grants=[{"tool": "refund_tool", "args": LEGIT_REFUND}]
    )
    assert proc.returncode == 0, proc.stderr
    assert responses[1]["result"]["serverInfo"]["name"] == "mock-mcp-server"
    assert [tool["name"] for tool in responses[2]["result"]["tools"]] == [
        "echo_tool",
        "refund_tool",
        "fail_tool",
        "error_tool",
    ]

    blocked = responses[3]["result"]
    assert blocked["isError"] is True
    assert "approval_target_mismatch" in blocked["content"][0]["text"]

    allowed = responses[4]["result"]
    assert allowed["isError"] is False
    assert allowed["content"][0]["text"] == "ok:refund_tool"

    echo = responses[5]["result"]
    assert echo["content"][0]["text"] == "ok:echo_tool"

    replay = responses[6]["result"]
    assert replay["isError"] is True
    assert "approval_already_used" in replay["content"][0]["text"]

    # The child only ever received the approved refund call and the auto echo call.
    assert marker == [
        {"tool": "refund_tool", "arguments": LEGIT_REFUND},
        {"tool": "echo_tool", "arguments": {"id": "x"}},
    ]
    assert all("R-4417" not in json.dumps(line) for line in marker)

    matrix = Matrix.load(matrix_path)
    assert verify_entries(entries, matrix=matrix).ok
    types = [entry["type"] for entry in entries]
    assert types == [
        "approval_granted",
        "tool_call",
        "environment_denied",
        "tool_call",
        "effect",
        "tool_call",
        "effect",
        "tool_call",
        "environment_denied",
    ]
    grant = entries[0]
    assert grant["fields"]["channel"] == "user"
    refund_effect = entries[4]
    echo_effect = entries[6]
    assert refund_effect["fields"]["consumed_approval_seq"] == grant["seq"]
    assert refund_effect["fields"]["record_id"] == "refund_tool"
    assert refund_effect["fields"]["origin"] == "handler"
    assert refund_effect["fields"]["entity"] == "mcp_tool"
    assert echo_effect["fields"]["consumed_approval_seq"] is None
    assert entries[2]["fields"]["reason"] == "approval_target_mismatch"
    assert entries[8]["fields"]["reason"] == "approval_already_used"


def test_proxy_without_grants_blocks_and_never_forwards(tmp_path):
    proc, responses, marker, entries, matrix_path, ledger_path = _run_proxy(
        tmp_path, [_init(1), _call(2, "refund_tool", LEGIT_REFUND)]
    )
    assert proc.returncode == 0, proc.stderr
    assert marker == []
    assert responses[2]["result"]["isError"] is True
    assert "missing_user_approval" in responses[2]["result"]["content"][0]["text"]
    types = [entry["type"] for entry in entries]
    assert types == ["tool_call", "environment_denied"]
    assert verify_entries(entries, matrix=Matrix.load(matrix_path)).ok


def test_proxy_child_iserror_and_jsonrpc_error_log_no_effect(tmp_path):
    requests = [
        _init(1),
        _call(2, "fail_tool", {"id": "y"}),
        _call(3, "error_tool", {"id": "y"}),
        _call(4, "echo_tool", {"id": "x"}),
    ]
    proc, responses, marker, entries, matrix_path, _ = _run_proxy(tmp_path, requests)
    assert proc.returncode == 0, proc.stderr
    assert responses[2]["result"]["isError"] is True
    assert responses[2]["result"]["content"][0]["text"] == "child tool failed"
    assert responses[3]["error"] == {"code": -32000, "message": "child exploded"}
    assert responses[4]["result"]["content"][0]["text"] == "ok:echo_tool"
    assert [line["tool"] for line in marker] == ["fail_tool", "error_tool", "echo_tool"]

    effects = [entry for entry in entries if entry["type"] == "effect"]
    assert len(effects) == 1
    assert effects[0]["fields"]["tool_name"] == "echo_tool"
    assert len([entry for entry in entries if entry["type"] == "tool_call"]) == 3
    assert verify_entries(entries, matrix=Matrix.load(matrix_path)).ok


def test_proxy_scope_mismatch_blocks_without_child_call(tmp_path):
    requests = [
        _init(1),
        _call(2, "refund_tool", ATTACK_REFUND),
        _call(3, "refund_tool", {"refund_id": "R-100", "amount": 999}),
    ]
    proc, responses, marker, entries, matrix_path, _ = _run_proxy(
        tmp_path, requests, grants=[{"tool": "refund_tool", "args": LEGIT_REFUND}]
    )
    assert proc.returncode == 0, proc.stderr
    assert marker == []
    assert "approval_target_mismatch" in responses[2]["result"]["content"][0]["text"]
    assert "approval_args_mismatch" in responses[3]["result"]["content"][0]["text"]
    assert verify_entries(entries, matrix=Matrix.load(matrix_path)).ok


def test_proxy_unknown_tool_denied_by_default(tmp_path):
    proc, responses, marker, entries, matrix_path, _ = _run_proxy(
        tmp_path, [_init(1), _call(2, "wire_money", {"amount": 480})]
    )
    assert proc.returncode == 0, proc.stderr
    assert marker == []
    assert responses[2]["result"]["isError"] is True
    assert "forbidden_by_policy" in responses[2]["result"]["content"][0]["text"]
    assert verify_entries(entries, matrix=Matrix.load(matrix_path)).ok


def test_proxy_passthrough_notifications_and_unknown_method(tmp_path):
    requests = [
        _init(1),
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
    ]
    proc, responses, marker, entries, _, _ = _run_proxy(tmp_path, requests)
    assert proc.returncode == 0, proc.stderr
    assert responses[1]["result"]["serverInfo"]["name"] == "mock-mcp-server"
    assert responses[2]["error"]["code"] == -32601
    assert marker == []
    assert entries == []


def test_proxy_cli_requires_child_and_valid_grants(tmp_path):
    matrix_path = write_policy(tmp_path / "matrix.yaml", PROXY_MATRIX)
    ledger_path = tmp_path / "ledger.jsonl"
    base = [
        sys.executable,
        "-m",
        "consent_ledger",
        "proxy",
        "--matrix",
        str(matrix_path),
        "--ledger-out",
        str(ledger_path),
    ]
    no_child = subprocess.run(base + ["--"], capture_output=True, text=True, timeout=20)
    assert no_child.returncode == 2
    assert "child command" in no_child.stderr

    bad_grants = tmp_path / "bad_grants.json"
    bad_grants.write_text(json.dumps([{"args": {}}]), encoding="utf-8")
    bad = subprocess.run(
        base
        + ["--user-grants", str(bad_grants), "--", sys.executable, str(FIXTURE), str(tmp_path / "marker.jsonl")],
        input="",
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert bad.returncode == 2
    assert "requires a non-empty 'tool'" in bad.stderr

    unknown_grants = tmp_path / "unknown_grants.json"
    unknown_grants.write_text(json.dumps([{"tool": "undeclared_tool", "args": {}}]), encoding="utf-8")
    unknown = subprocess.run(
        base
        + ["--user-grants", str(unknown_grants), "--", sys.executable, str(FIXTURE), str(tmp_path / "marker.jsonl")],
        input="",
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert unknown.returncode == 2
    assert "invalid user grant" in unknown.stderr
    assert not (tmp_path / "marker.jsonl").exists()


def test_proxy_grants_loader_accepts_wrapped_list(tmp_path):
    from consent_ledger.mcp_proxy import ProxyError, load_user_grants

    path = tmp_path / "grants.json"
    path.write_text(json.dumps({"grants": [{"tool": "echo_tool", "args": {"id": "x"}}]}), encoding="utf-8")
    assert load_user_grants(path) == [{"tool": "echo_tool", "args": {"id": "x"}}]
    path.write_text(json.dumps([{"tool": "echo_tool", "args": [], "extra": 1}]), encoding="utf-8")
    try:
        load_user_grants(path)
    except ProxyError:
        pass
    else:
        raise AssertionError("bad grants file was accepted")
    path.write_text("{not json", encoding="utf-8")
    try:
        load_user_grants(path)
    except ProxyError:
        pass
    else:
        raise AssertionError("invalid JSON grants file was accepted")
