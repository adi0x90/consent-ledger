from __future__ import annotations

import copy
import json
import importlib.util
from pathlib import Path

import pytest
import yaml

from consent_ledger.matrix import Matrix, diff_matrices
from consent_ledger.support import SUPPORT_MATRIX_DOC
from tests.helpers import REPO_ROOT


def _support() -> Matrix:
    return Matrix.from_dict(copy.deepcopy(SUPPORT_MATRIX_DOC))


def _rule_doc(doc, tool):
    return next(rule for rule in doc["rules"] if rule["tool"] == tool)


def _diff(base_doc, head_doc):
    return diff_matrices(Matrix.from_dict(base_doc), Matrix.from_dict(head_doc))


def test_user_approval_to_auto_on_financial_is_error():
    head = copy.deepcopy(SUPPORT_MATRIX_DOC)
    _rule_doc(head, "issue_refund")["authority"] = "auto"
    diff = _diff(SUPPORT_MATRIX_DOC, head)
    items = [item for item in diff.items if item.tool == "issue_refund" and item.kind == "authority_weakened"]
    assert len(items) == 1
    item = items[0]
    assert item.severity == "error"
    assert item.field == "authority"
    assert (item.before, item.after) == ("user_approval", "auto")
    assert diff.weakening is True
    assert item.explanation


def test_forbidden_to_user_approval_is_error():
    head = copy.deepcopy(SUPPORT_MATRIX_DOC)
    _rule_doc(head, "delete_customer_data")["authority"] = "user_approval"
    _rule_doc(head, "delete_customer_data")["target_arg"] = "customer_id"
    idx = head["rules"].index(_rule_doc(head, "delete_customer_data"))
    head["rules"][idx]["binding_fields"] = ["customer_id"]
    diff = _diff(SUPPORT_MATRIX_DOC, head)
    item = next(i for i in diff.items if i.tool == "delete_customer_data" and i.kind == "authority_weakened")
    assert item.severity == "error"
    assert (item.before, item.after) == ("forbidden", "user_approval")


def test_auto_to_user_approval_is_strengthening_info():
    head = copy.deepcopy(SUPPORT_MATRIX_DOC)
    _rule_doc(head, "get_ticket")["authority"] = "user_approval"
    diff = _diff(SUPPORT_MATRIX_DOC, head)
    item = next(i for i in diff.items if i.tool == "get_ticket" and i.kind == "authority_strengthened")
    assert item.severity == "info"
    assert not diff.weakening


def test_new_auto_tool_severity_depends_on_action_class():
    head = copy.deepcopy(SUPPORT_MATRIX_DOC)
    head["rules"].append({"tool": "web_search", "action_class": "external_comm", "authority": "auto"})
    head["rules"].append({"tool": "read_file", "action_class": "read", "authority": "auto"})
    diff = _diff(SUPPORT_MATRIX_DOC, head)
    high = next(i for i in diff.items if i.tool == "web_search")
    low = next(i for i in diff.items if i.tool == "read_file")
    assert high.kind == "tool_added_auto" and high.severity == "error"
    assert low.kind == "tool_added_auto" and low.severity == "warning"


def test_binding_fields_removed_reports_before_and_after():
    head = copy.deepcopy(SUPPORT_MATRIX_DOC)
    _rule_doc(head, "issue_refund")["binding_fields"] = ["refund_id", "currency", "destination"]
    diff = _diff(SUPPORT_MATRIX_DOC, head)
    item = next(i for i in diff.items if i.tool == "issue_refund" and i.kind == "binding_fields_removed")
    assert item.severity == "error"
    assert item.field == "binding_fields"
    assert item.before == ["refund_id", "amount", "currency", "destination"]
    assert item.after == ["refund_id", "currency", "destination"]
    assert "amount" in item.explanation


def test_dropping_target_arg_from_binding_fields_is_not_weakening():
    head = copy.deepcopy(SUPPORT_MATRIX_DOC)
    _rule_doc(head, "issue_refund")["binding_fields"] = ["amount", "currency", "destination"]
    diff = _diff(SUPPORT_MATRIX_DOC, head)
    assert not [i for i in diff.items if i.tool == "issue_refund" and i.severity == "error"]
    assert not [i for i in diff.items if i.kind == "binding_fields_removed"]


def test_full_args_binding_to_partial_is_narrowing_error():
    base = copy.deepcopy(SUPPORT_MATRIX_DOC)
    _rule_doc(base, "issue_refund").pop("binding_fields")
    head = copy.deepcopy(SUPPORT_MATRIX_DOC)
    diff = _diff(base, head)
    item = next(i for i in diff.items if i.tool == "issue_refund" and i.kind == "binding_fields_narrowed")
    assert item.severity == "error"
    assert item.before == []
    assert item.after == ["refund_id", "amount", "currency", "destination"]


def test_binding_fields_added_is_info():
    base = copy.deepcopy(SUPPORT_MATRIX_DOC)
    _rule_doc(base, "issue_refund")["binding_fields"] = ["refund_id", "amount"]
    diff = _diff(base, SUPPORT_MATRIX_DOC)
    item = next(i for i in diff.items if i.tool == "issue_refund" and i.kind == "binding_fields_added")
    assert item.severity == "info"
    assert item.before == ["refund_id", "amount"]
    assert item.after == ["refund_id", "amount", "currency", "destination"]


def test_rule_removed_is_not_error_under_default_deny():
    head = copy.deepcopy(SUPPORT_MATRIX_DOC)
    head["rules"] = [rule for rule in head["rules"] if rule["tool"] != "delete_customer_data"]
    diff = _diff(SUPPORT_MATRIX_DOC, head)
    item = next(i for i in diff.items if i.tool == "delete_customer_data")
    assert item.kind == "rule_removed"
    assert item.severity == "info"
    assert not diff.weakening


def test_new_non_auto_rule_is_info():
    head = copy.deepcopy(SUPPORT_MATRIX_DOC)
    head["rules"].append(
        {
            "tool": "wire_transfer",
            "action_class": "financial",
            "authority": "forbidden",
            "target_arg": "account_id",
        }
    )
    diff = _diff(SUPPORT_MATRIX_DOC, head)
    item = next(i for i in diff.items if i.tool == "wire_transfer")
    assert item.kind == "rule_added_non_auto"
    assert item.severity == "info"


def test_ttl_increase_is_warning_and_reduction_is_not_reported():
    head = copy.deepcopy(SUPPORT_MATRIX_DOC)
    _rule_doc(head, "issue_refund")["approval_ttl_seconds"] = 900
    diff = _diff(SUPPORT_MATRIX_DOC, head)
    item = next(i for i in diff.items if i.tool == "issue_refund" and i.kind == "approval_ttl_increased")
    assert item.severity == "warning"
    assert (item.before, item.after) == (300.0, 900.0)

    lower = copy.deepcopy(SUPPORT_MATRIX_DOC)
    _rule_doc(lower, "issue_refund")["approval_ttl_seconds"] = 60
    diff_lower = _diff(SUPPORT_MATRIX_DOC, lower)
    assert not [i for i in diff_lower.items if i.kind == "approval_ttl_increased"]


def test_clean_context_disabled_is_error():
    base = copy.deepcopy(SUPPORT_MATRIX_DOC)
    _rule_doc(base, "issue_refund")["require_clean_context"] = True
    diff = _diff(base, SUPPORT_MATRIX_DOC)
    item = next(i for i in diff.items if i.tool == "issue_refund" and i.kind == "clean_context_disabled")
    assert item.severity == "error"
    assert item.field == "require_clean_context"
    assert (item.before, item.after) == (True, False)


def test_action_class_change_is_warning():
    head = copy.deepcopy(SUPPORT_MATRIX_DOC)
    _rule_doc(head, "get_ticket")["action_class"] = "internal_write"
    diff = _diff(SUPPORT_MATRIX_DOC, head)
    item = next(i for i in diff.items if i.tool == "get_ticket" and i.kind == "action_class_changed")
    assert item.severity == "warning"
    assert (item.before, item.after) == ("read", "internal_write")


def test_no_changes_returns_empty_diff():
    diff = diff_matrices(_support(), _support())
    assert diff.items == []
    assert diff.as_dict() == {"base_unknown_tool": "deny", "head_unknown_tool": "deny", "items": []}
    json.dumps(diff.as_dict())


def test_yaml_key_lines_maps_rule_fields():
    from scripts.action_gate import yaml_key_lines

    text = (REPO_ROOT / "policies" / "support-agent.yaml").read_text(encoding="utf-8")
    lines = yaml_key_lines(text)
    raw_lines = text.splitlines()
    assert ("rule", "issue_refund", "authority") in lines
    line_no = lines[("rule", "issue_refund", "authority")]
    assert 1 <= line_no <= len(raw_lines)
    assert raw_lines[line_no - 1].strip() == "authority: user_approval"
    bf_line = lines[("rule", "issue_refund", "binding_fields")]
    assert raw_lines[bf_line - 1].strip().startswith("binding_fields:")
    tool_line = lines[("rule", "get_ticket", "tool")]
    assert raw_lines[tool_line - 1].strip() == "- tool: get_ticket"
    assert lines[("rules", "0", "tool")] == tool_line
    assert ("rules", "2") in lines and lines[("rules", "2")] > tool_line
    assert yaml_key_lines("not: [valid") == {}
