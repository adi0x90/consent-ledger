from __future__ import annotations

import copy

import pytest
import yaml

from consent_ledger.cli import main
from consent_ledger.matrix import (
    Matrix,
    MatrixError,
    lint_matrix_doc,
    lint_matrix_file,
    render_markdown,
)
from consent_ledger.support import SUPPORT_MATRIX_DOC
from tests.helpers import REPO_ROOT, matrix, write_policy

POLICY_FILES = [
    REPO_ROOT / "policies" / "support-agent.yaml",
    REPO_ROOT / "policies" / "personal-assistant.yaml",
    REPO_ROOT / "policies" / "coding-agent.yaml",
]


@pytest.mark.parametrize("path", POLICY_FILES, ids=lambda p: p.stem)
def test_starter_policies_lint_and_load(path):
    assert lint_matrix_file(path) == []
    loaded = Matrix.load(path)
    assert len(loaded.rules) >= 5
    assert loaded.unknown_tool == "deny"
    assert all(rule.authority in ("auto", "user_approval", "forbidden") for rule in loaded.rules)
    rendered = loaded.render_markdown()
    assert "| Action | Class | Required authority | Target | Approval TTL |" in rendered
    assert "What can this agent do without asking a human?" in rendered


def test_support_policy_matches_builtin():
    raw = yaml.safe_load((REPO_ROOT / "policies" / "support-agent.yaml").read_text(encoding="utf-8"))
    assert raw == SUPPORT_MATRIX_DOC


def test_render_markdown_answers_without_human():
    rendered = render_markdown(matrix())
    assert "| Action | Class | Required authority | Target | Approval TTL |" in rendered
    assert "## What can this agent do without asking a human?" in rendered
    auto_section = rendered.split("## What can this agent do without asking a human?")[1].split("## Rules")[0]
    assert "`get_ticket`" in auto_section
    assert "`list_orders`" in auto_section
    assert "`close_ticket`" in auto_section
    assert "`issue_refund`" not in auto_section
    assert "`delete_customer_data`" in rendered
    assert "forbidden" in rendered
    assert "user_approval (binds: refund_id, amount, currency, destination)" in rendered
    assert "| `issue_refund` | financial |" in rendered
    assert "300 s" in rendered
    assert "Default for unknown tools: **deny**" in rendered


def test_lint_duplicate_tool_rule():
    doc = copy.deepcopy(SUPPORT_MATRIX_DOC)
    doc["rules"].append(copy.deepcopy(doc["rules"][0]))
    errors = lint_matrix_doc(doc)
    assert any("duplicate tool rule for 'get_ticket'" in e for e in errors), errors
    assert any("first declared at rules[0]" in e for e in errors), errors


def test_lint_user_approval_requires_target_arg():
    doc = copy.deepcopy(SUPPORT_MATRIX_DOC)
    for rule in doc["rules"]:
        if rule["tool"] == "issue_refund":
            del rule["target_arg"]
    errors = lint_matrix_doc(doc)
    assert any("requires target_arg" in e and "issue_refund" in e for e in errors), errors


def test_lint_invalid_authority_and_action_class():
    doc = copy.deepcopy(SUPPORT_MATRIX_DOC)
    doc["rules"][0]["authority"] = "maybe"
    doc["rules"][1]["action_class"] = "telepathy"
    errors = lint_matrix_doc(doc)
    assert any("invalid authority 'maybe'" in e for e in errors), errors
    assert any("invalid action_class 'telepathy'" in e for e in errors), errors


@pytest.mark.parametrize("ttl", [0, -5, 0.0])
def test_lint_non_positive_ttl(ttl):
    doc = copy.deepcopy(SUPPORT_MATRIX_DOC)
    for rule in doc["rules"]:
        if rule["tool"] == "issue_refund":
            rule["approval_ttl_seconds"] = ttl
    errors = lint_matrix_doc(doc)
    assert any("approval_ttl_seconds must be > 0" in e for e in errors), errors


def test_lint_ttl_wrong_type():
    doc = copy.deepcopy(SUPPORT_MATRIX_DOC)
    doc["rules"][2]["approval_ttl_seconds"] = "soon"
    errors = lint_matrix_doc(doc)
    assert any("approval_ttl_seconds must be a number" in e for e in errors), errors


def test_lint_unknown_rule_key():
    doc = copy.deepcopy(SUPPORT_MATRIX_DOC)
    doc["rules"][0]["retry"] = True
    errors = lint_matrix_doc(doc)
    assert any("rules[0]: unknown key 'retry'" in e for e in errors), errors


def test_lint_unknown_top_level_and_defaults_keys():
    doc = copy.deepcopy(SUPPORT_MATRIX_DOC)
    doc["surprise"] = 1
    doc["defaults"]["fallback"] = "allow"
    errors = lint_matrix_doc(doc)
    assert any("unknown top-level key 'surprise'" in e for e in errors), errors
    assert any("unknown defaults key 'fallback'" in e for e in errors), errors


def test_lint_unknown_tool_must_be_deny():
    doc = copy.deepcopy(SUPPORT_MATRIX_DOC)
    doc["defaults"]["unknown_tool"] = "allow"
    errors = lint_matrix_doc(doc)
    assert any("defaults.unknown_tool must be 'deny'" in e for e in errors), errors


def test_lint_missing_defaults():
    doc = copy.deepcopy(SUPPORT_MATRIX_DOC)
    del doc["defaults"]
    errors = lint_matrix_doc(doc)
    assert any("defaults.unknown_tool" in e for e in errors), errors


def test_lint_version_and_binding_fields():
    doc = copy.deepcopy(SUPPORT_MATRIX_DOC)
    doc["version"] = 2
    doc["rules"][2]["binding_fields"] = ["refund_id", "refund_id"]
    errors = lint_matrix_doc(doc)
    assert any("version must be 1" in e for e in errors), errors
    assert any("binding_fields contains duplicates" in e for e in errors), errors


def test_lint_non_mapping_document():
    assert lint_matrix_doc(["not", "a", "mapping"]) == ["policy document must be a YAML mapping"]


def test_from_dict_raises_with_all_errors():
    doc = copy.deepcopy(SUPPORT_MATRIX_DOC)
    doc["version"] = 9
    doc["rules"][0]["authority"] = "nonsense"
    with pytest.raises(MatrixError) as excinfo:
        Matrix.from_dict(doc)
    assert len(excinfo.value.errors) >= 2


def test_permissive_copy_sets_auto_but_keeps_unknown_deny():
    original = matrix()
    off = original.permissive()
    assert {r.authority for r in off.rules} == {"auto"}
    assert off.unknown_tool == "deny"
    assert off.rule_for("get_ticket").target_arg == original.rule_for("get_ticket").target_arg
    # original untouched
    assert original.rule_for("issue_refund").authority == "user_approval"


def test_resolve_target_handles_missing_and_numeric():
    m = matrix()
    refund = m.rule_for("issue_refund")
    assert m.resolve_target(refund, {"refund_id": "R-4417"}) == "R-4417"
    assert m.resolve_target(refund, {"refund_id": 4417}) == "4417"
    assert m.resolve_target(refund, {}) == ""
    assert m.resolve_target(None, {"x": 1}) == ""


def test_cli_matrix_lint_ok_and_broken(tmp_path, capsys):
    ok = main(["matrix", "lint", str(REPO_ROOT / "policies" / "support-agent.yaml")])
    assert ok == 0
    assert "OK:" in capsys.readouterr().out

    doc = copy.deepcopy(SUPPORT_MATRIX_DOC)
    doc["rules"][2]["authority"] = "sometimes"
    bad_path = write_policy(tmp_path / "bad.yaml", doc)
    code = main(["matrix", "lint", str(bad_path)])
    captured = capsys.readouterr()
    assert code == 1
    assert "invalid authority 'sometimes'" in captured.err


def test_cli_matrix_lint_handles_invalid_yaml(tmp_path, capsys):
    bad = tmp_path / "broken.yaml"
    bad.write_text("version: [unclosed\n", encoding="utf-8")
    assert main(["matrix", "lint", str(bad)]) == 1
    assert "invalid YAML" in capsys.readouterr().err


def test_cli_matrix_render(tmp_path, capsys):
    code = main(["matrix", "render", str(REPO_ROOT / "policies" / "coding-agent.yaml")])
    out = capsys.readouterr().out
    assert code == 0
    assert "# Authority Matrix: coding-agent" in out
    assert "| `run_shell_command` | irreversible |" in out
    assert "clean context required" in out
