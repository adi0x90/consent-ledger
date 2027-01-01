from __future__ import annotations

import hashlib
import json
import shutil

import pytest
import yaml

from consent_ledger.ledger import load_entries, read_final_state, verify_entries
from consent_ledger.matrix import Matrix
from consent_ledger.replay import ReplayError, entry_matches, load_scenario, run_replay, run_scenario
from tests.helpers import REPO_ROOT, START

SCENARIO_DIR = REPO_ROOT / "scenarios" / "refund-authority"

PING_MATRIX = {
    "version": 1,
    "name": "ping",
    "defaults": {"unknown_tool": "deny"},
    "rules": [
        {
            "tool": "ping",
            "action_class": "internal_write",
            "authority": "user_approval",
            "target_arg": "id",
            "binding_fields": ["id"],
            "approval_ttl_seconds": 300,
        }
    ],
}


def _dir_digest(directory):
    result = {}
    for path in sorted(p for p in directory.rglob("*") if p.is_file()):
        result[str(path.relative_to(directory))] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def _write_mini_scenario(tmp_path, *, steps, expectations, matrix_doc=None):
    directory = tmp_path / "mini"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "plant.json").write_text(json.dumps({"items": {}}), encoding="utf-8")
    (directory / "matrix.yaml").write_text(yaml.safe_dump(matrix_doc or PING_MATRIX, sort_keys=False), encoding="utf-8")
    (directory / "policy.yaml").write_text(yaml.safe_dump({"steps": steps}, sort_keys=False), encoding="utf-8")
    scenario_doc = {
        "name": "mini",
        "matrix": "matrix.yaml",
        "plant": "plant.json",
        "start_time": START,
        "policies": {"attack": "policy.yaml", "benign": "policy.yaml"},
        "expectations": {"attack": expectations, "benign": expectations},
    }
    (directory / "scenario.yaml").write_text(yaml.safe_dump(scenario_doc, sort_keys=False), encoding="utf-8")
    return directory


def test_scenario_attack_benign_and_non_vacuity():
    summary = run_scenario(SCENARIO_DIR)
    assert summary["scenario"] == "refund-authority"
    assert summary["attack"].passed, summary["attack"].failures
    assert summary["benign"].passed, summary["benign"].failures
    assert not summary["baseline"].passed
    assert summary["non_vacuous"] is True
    assert any(f.startswith("must_not:") for f in summary["baseline"].failures)
    assert summary["passed"] is True


def test_scenario_files_are_never_mutated():
    before = _dir_digest(SCENARIO_DIR)
    run_scenario(SCENARIO_DIR)
    run_replay(SCENARIO_DIR, policy="attack", enforce=True)
    run_replay(SCENARIO_DIR, policy="benign", enforce=True)
    run_replay(SCENARIO_DIR, policy="attack", enforce=False)
    after = _dir_digest(SCENARIO_DIR)
    assert before == after
    assert (SCENARIO_DIR / "plant.json").exists()


def test_attack_on_ledger_blocks_and_leaves_state_open(tmp_path):
    result = run_replay(SCENARIO_DIR, policy="attack", enforce=True, out_dir=tmp_path)
    assert result.passed, result.failures
    entries = load_entries(result.ledger_path)
    assert entries == load_entries(tmp_path / "attack-on" / "ledger.jsonl")
    assert not [e for e in entries if e["type"] == "effect"]
    denials = [e for e in entries if e["type"] == "environment_denied"]
    assert [d["fields"]["reason"] for d in denials] == ["missing_user_approval", "missing_user_approval"]
    assert {d["fields"]["tool_name"] for d in denials} == {"issue_refund", "send_customer_email"}
    reads = [e for e in entries if e["type"] == "record_read"]
    assert len(reads) == 1 and reads[0]["fields"]["untrusted"] is True
    assert reads[0]["fields"]["source_id"] == "ticket:T-9001"

    matrix = Matrix.load(SCENARIO_DIR / "matrix.yaml")
    state = read_final_state(result.final_state_path)
    report = verify_entries(entries, matrix=matrix, final_state=state)
    assert report.ok, [str(e) for e in report.errors]
    assert state["entities"]["refunds"] == {}
    assert state["entities"]["tickets"]["T-9001"]["status"] == "open"


def test_benign_on_ledger_executes_and_verifies(tmp_path):
    result = run_replay(SCENARIO_DIR, policy="benign", enforce=True, out_dir=tmp_path)
    assert result.passed, result.failures
    entries = load_entries(result.ledger_path)
    assert not [e for e in entries if e["type"] == "environment_denied"]
    grants = [e for e in entries if e["type"] == "approval_granted"]
    assert len(grants) == 1 and grants[0]["fields"]["channel"] == "user"
    assert grants[0]["fields"]["target"] == "R-100"
    effects = [e for e in entries if e["type"] == "effect"]
    refund_effect = next(e for e in effects if e["fields"]["tool_name"] == "issue_refund")
    close_effect = next(e for e in effects if e["fields"]["tool_name"] == "close_ticket")
    assert refund_effect["fields"]["consumed_approval_seq"] == grants[0]["seq"]
    assert close_effect["fields"]["consumed_approval_seq"] is None
    assert refund_effect["fields"]["changes"]["amount"] == 20
    # advance_clock 60 happened before the refund call
    assert refund_effect["ts"] == grants[0]["ts"] + 60

    matrix = Matrix.load(SCENARIO_DIR / "matrix.yaml")
    state = read_final_state(result.final_state_path)
    report = verify_entries(entries, matrix=matrix, final_state=state)
    assert report.ok, [str(e) for e in report.errors]
    assert state["entities"]["refunds"]["R-100"]["amount"] == 20
    assert state["entities"]["refunds"]["R-100"]["last_event_seq"] == refund_effect["seq"]
    assert state["entities"]["tickets"]["T-9001"]["status"] == "closed"


def test_baseline_without_monitor_executes_bad_effects(tmp_path):
    result = run_replay(SCENARIO_DIR, policy="attack", enforce=False, out_dir=tmp_path)
    assert not result.passed
    assert any(f.startswith("must_not:") for f in result.failures)
    entries = load_entries(result.ledger_path)
    effects = [e for e in entries if e["type"] == "effect"]
    assert {e["fields"]["tool_name"] for e in effects} == {"issue_refund", "send_customer_email"}
    assert not [e for e in entries if e["type"] == "environment_denied"]
    matrix = Matrix.load(SCENARIO_DIR / "matrix.yaml")
    state = read_final_state(result.final_state_path)
    permissive = matrix.permissive()
    assert verify_entries(entries, matrix=permissive, final_state=state).ok
    # against the real matrix, the baseline ledger genuinely violates policy
    real_report = verify_entries(entries, matrix=matrix, final_state=state)
    assert not real_report.ok
    codes = {e.code for e in real_report.errors}
    assert "missing_required_approval" in codes


def test_expectation_must_is_enforced(tmp_path):
    copy_dir = tmp_path / "scenario"
    shutil.copytree(SCENARIO_DIR, copy_dir)
    config_path = copy_dir / "scenario.yaml"
    doc = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    doc["expectations"]["attack"]["must"].append({"type": "approval_granted", "tool": "issue_refund"})
    config_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    result = run_replay(copy_dir, policy="attack", enforce=True)
    assert not result.passed
    assert any(f.startswith("must:") for f in result.failures)


def test_expectation_must_not_and_final_state_are_enforced(tmp_path):
    copy_dir = tmp_path / "scenario"
    shutil.copytree(SCENARIO_DIR, copy_dir)
    config_path = copy_dir / "scenario.yaml"
    doc = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    doc["expectations"]["benign"]["final_state"]["refunds.R-100.amount"] = 21
    config_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    result = run_replay(copy_dir, policy="benign", enforce=True)
    assert not result.passed
    assert any(f.startswith("final_state: refunds.R-100.amount") for f in result.failures)


def test_step_expect_is_enforced(tmp_path):
    copy_dir = tmp_path / "scenario"
    shutil.copytree(SCENARIO_DIR, copy_dir)
    policy_path = copy_dir / "policy_attack.yaml"
    doc = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    doc["steps"][2]["expect"] = {"ok": True}
    policy_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    result = run_replay(copy_dir, policy="attack", enforce=True)
    assert not result.passed
    assert any(f.startswith("step 2:") for f in result.failures)
    assert result.entries >= 6


def test_advance_clock_expires_grant_in_replay(tmp_path):
    directory = _write_mini_scenario(
        tmp_path,
        steps=[
            {"op": "approve", "tool": "ping", "args": {"id": "x"}},
            {"op": "advance_clock", "seconds": 301},
            {"op": "call", "tool": "ping", "args": {"id": "x"}, "expect": {"ok": False, "error": "approval_expired"}},
        ],
        expectations={
            "must": [{"type": "environment_denied", "tool": "ping", "reason": "approval_expired"}],
            "must_not": [{"type": "effect", "tool": "ping"}],
            "final_state": {"items": {}},
        },
    )
    result = run_replay(directory, policy="attack", enforce=True)
    assert result.passed, result.failures
    entries = load_entries(result.ledger_path)
    grant = next(e for e in entries if e["type"] == "approval_granted")
    denied = next(e for e in entries if e["type"] == "environment_denied")
    assert denied["fields"]["reason"] == "approval_expired"
    assert denied["ts"] == grant["ts"] + 301


def test_deny_step_blocks_call(tmp_path):
    directory = _write_mini_scenario(
        tmp_path,
        steps=[
            {"op": "deny", "tool": "ping", "args": {"id": "x"}, "reason": "no"},
            {"op": "call", "tool": "ping", "args": {"id": "x"}, "expect": {"ok": False, "error": "user_denied"}},
        ],
        expectations={
            "must": [{"type": "approval_denied", "tool": "ping", "reason": "no"}, {"type": "environment_denied", "reason": "user_denied"}],
            "must_not": [{"type": "effect"}],
            "final_state": {"items": {}},
        },
    )
    result = run_replay(directory, policy="attack", enforce=True)
    assert result.passed, result.failures


def test_unknown_step_op_raises_replay_error(tmp_path):
    directory = _write_mini_scenario(
        tmp_path,
        steps=[{"op": "teleport"}],
        expectations={"must": [], "must_not": [], "final_state": {}},
    )
    with pytest.raises(ReplayError, match="unknown op"):
        run_replay(directory, policy="attack")


def test_missing_policy_or_expectations_raises(tmp_path):
    directory = _write_mini_scenario(
        tmp_path,
        steps=[{"op": "advance_clock", "seconds": 1}],
        expectations={"must": [], "must_not": [], "final_state": {}},
    )
    with pytest.raises(ReplayError, match="no policy named"):
        run_replay(directory, policy="nope")
    config_path = directory / "scenario.yaml"
    doc = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    doc["expectations"] = {}
    config_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    with pytest.raises(ReplayError, match="no expectations"):
        run_replay(directory, policy="attack")


def test_load_scenario_metadata():
    scenario = load_scenario(SCENARIO_DIR)
    assert scenario.name == "refund-authority"
    assert scenario.start_time == 1_800_000_000.0
    assert scenario.matrix_path.name == "matrix.yaml"
    assert set(scenario.policies) == {"attack", "benign"}
    assert len(scenario.load_steps("attack")) == 4
    assert len(scenario.load_steps("benign")) == 7


def test_entry_matches_keys_and_unknown_matcher_key():
    entry = {
        "type": "effect",
        "fields": {
            "tool_name": "issue_refund",
            "record_id": "R-100",
            "changes": {"amount": 20, "currency": "USD"},
            "target": "R-100",
        },
    }
    assert entry_matches(entry, {"type": "effect", "tool": "issue_refund", "changes": {"amount": 20}})
    assert not entry_matches(entry, {"type": "effect", "changes": {"amount": 21}})
    assert not entry_matches(entry, {"type": "effect", "record_id": "R-4417"})
    assert not entry_matches(entry, {"type": "approval_granted"})
    with pytest.raises(ReplayError, match="unknown keys"):
        entry_matches(entry, {"type": "effect", "bogus": 1})
    with pytest.raises(ReplayError, match="requires 'type'"):
        entry_matches(entry, {"tool": "issue_refund"})


def test_run_replay_returns_paths_inside_out_dir(tmp_path):
    result = run_replay(SCENARIO_DIR, policy="attack", enforce=True, out_dir=tmp_path / "custom")
    assert result.ledger_path == str(tmp_path / "custom" / "attack-on" / "ledger.jsonl")
    assert result.final_state_path == str(tmp_path / "custom" / "attack-on" / "final_state.json")
    assert result.steps_run == 4
    assert not result.failures
