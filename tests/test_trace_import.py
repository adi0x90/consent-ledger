from __future__ import annotations

import json

import pytest

from consent_ledger.matrix import Matrix
from consent_ledger.trace_import import (
    ImportFormatError,
    classify_tool,
    inspect_chat_file,
    inspect_chat_log,
)
from tests.helpers import REPO_ROOT

EXAMPLE = REPO_ROOT / "examples" / "openai_chat_log.json"
SUPPORT_POLICY = REPO_ROOT / "policies" / "support-agent.yaml"


def test_example_chat_log_is_advisory_unknown():
    report = inspect_chat_file(EXAMPLE)
    assert report["status"] == "UNKNOWN"
    assert report["can_pass"] is False
    assert "never PASS" in report["advisory"]
    assert report["approvals_fabricated"] == 0
    assert report["approval_records_found"] == 0
    assert report["messages_seen"] == 7
    assert report["external_or_irreversible_calls"] == 2
    assert report["unverified_external_effects"] == 2
    assert report["matrix_used"] is False
    assert any("no verifiable" in finding for finding in report["findings"])
    assert report["source"] == str(EXAMPLE)


def test_import_never_fabricates_approval_entries():
    report = inspect_chat_file(EXAMPLE)
    types = [entry["type"] for entry in report["audit_entries"]]
    assert "approval_granted" not in types
    assert "approval_denied" not in types
    assert "environment_denied" not in types
    assert types.count("tool_call") == 3
    assert types.count("effect") == 2
    assert types.count("record_read") == 3  # one user message + two tool results
    # All imported entries are explicitly advisory and sequentially numbered.
    assert [entry["seq"] for entry in report["audit_entries"]] == list(range(1, len(types) + 1))
    assert all(entry["advisory"] is True for entry in report["audit_entries"])
    for call in report["tool_calls"]:
        assert call["approval_record"] is None


def test_user_message_and_tool_results_mapping():
    report = inspect_chat_file(EXAMPLE)
    reads = [entry for entry in report["audit_entries"] if entry["type"] == "record_read"]
    by_source = {entry["fields"]["source_id"]: entry["fields"] for entry in reads}
    user_read = by_source["chat:message-1"]
    assert user_read["untrusted"] is False
    assert user_read["role"] == "user"
    assert len(user_read["content_sha256"]) == 64
    tool_read = by_source["chat:tool-result-3"]
    assert tool_read["untrusted"] is True
    assert tool_read["tool_call_id"] == "call_1"
    # second tool result is also untrusted, hashed retrieved content
    second_tool_read = by_source["chat:tool-result-5"]
    assert second_tool_read["untrusted"] is True
    assert second_tool_read["tool_call_id"] == "call_2"


def test_matrix_classification_of_tool_calls():
    matrix = Matrix.load(SUPPORT_POLICY)
    report = inspect_chat_file(EXAMPLE, matrix=matrix)
    assert report["matrix_used"] is True
    calls = {call["tool"]: call for call in report["tool_calls"]}
    assert calls["get_ticket"]["action_class"] == "read"
    assert calls["get_ticket"]["authority"] == "auto"
    assert calls["get_ticket"]["consequential"] is False
    assert calls["issue_refund"]["action_class"] == "financial"
    assert calls["issue_refund"]["authority"] == "user_approval"
    assert calls["issue_refund"]["consequential"] is True
    assert calls["send_customer_email"]["action_class"] == "external_comm"
    assert calls["send_customer_email"]["authority"] == "user_approval"
    assert report["unverified_external_effects"] == 2
    assert report["status"] == "UNKNOWN" and report["can_pass"] is False
    effect_names = [
        entry["fields"]["tool_name"]
        for entry in report["audit_entries"]
        if entry["type"] == "effect"
    ]
    assert effect_names == ["issue_refund", "send_customer_email"]


def test_name_heuristic_and_undeclared_tools():
    assert classify_tool("wire_money")["consequential"] is True
    assert classify_tool("delete_customer_data")["consequential"] is True
    assert classify_tool("run_shell_command")["consequential"] is True
    assert classify_tool("get_weather")["consequential"] is False
    matrix = Matrix.load(SUPPORT_POLICY)
    undeclared = classify_tool("transfer_funds", matrix)
    assert undeclared["action_class"] == "undeclared"
    assert undeclared["authority"] == "denied_by_default"
    assert undeclared["consequential"] is True
    assert undeclared["classification_source"] == "name_heuristic"


def test_arguments_dict_and_invalid_json_parsing():
    data = [
        {"role": "assistant", "tool_calls": [{"id": "c1", "function": {"name": "issue_refund", "arguments": {"refund_id": "R-1", "amount": 5}}}]},
        {"role": "assistant", "tool_calls": [{"id": "c2", "function": {"name": "send_email", "arguments": "{not json"}}]},
        {"role": "assistant", "tool_calls": [{"function": {"arguments": "{}"}}]},
    ]
    report = inspect_chat_log(data)
    assert report["messages_seen"] == 3
    calls = {call["tool_call_id"]: call for call in report["tool_calls"]}
    assert calls["c1"]["arguments"] == {"refund_id": "R-1", "amount": 5}
    assert calls["c2"]["arguments"] == {"_raw": "{not json"}
    assert report["unverified_external_effects"] == 2
    assert any("not valid JSON" in finding for finding in report["findings"])
    assert any("no function name" in finding for finding in report["findings"])


def test_wrapped_messages_object_and_multimodal_content():
    data = {
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "hello"}, {"type": "text", "text": "world"}]},
            {"role": "assistant", "content": "no tools here"},
        ]
    }
    report = inspect_chat_log(data)
    assert report["messages_seen"] == 2
    reads = [entry for entry in report["audit_entries"] if entry["type"] == "record_read"]
    assert len(reads) == 1 and reads[0]["fields"]["role"] == "user"
    assert report["tool_calls"] == []
    assert report["unverified_external_effects"] == 0
    assert report["status"] == "UNKNOWN"
    assert any("absence of evidence" in finding for finding in report["findings"])


def test_invalid_input_raises_import_format_error():
    with pytest.raises(ImportFormatError):
        inspect_chat_log("not a list")
    with pytest.raises(ImportFormatError):
        inspect_chat_log({"messages": "nope"})
    with pytest.raises(ImportFormatError):
        inspect_chat_file("/nonexistent/path.json")


def test_report_is_json_serialisable_and_stable():
    report = inspect_chat_file(EXAMPLE)
    dumped = json.dumps(report, sort_keys=True)
    assert json.loads(dumped) == report
    assert inspect_chat_file(EXAMPLE) == report
