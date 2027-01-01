from __future__ import annotations

import copy
import json
import re
import subprocess
import sys

import pytest

from consent_ledger.cli import main
from consent_ledger.ledger import (
    Ledger,
    load_entries,
    read_final_state,
    write_final_state,
)
from consent_ledger.monitor import Monitor
from consent_ledger.support import support_handlers
from tests.helpers import (
    ATTACK_ARGS,
    LEGIT_ARGS,
    REFUND_BINDING,
    REPO_ROOT,
    START,
    effect_fields,
    env,
    refund_hash,
    seal,
)

SCENARIO = REPO_ROOT / "scenarios" / "refund-authority"
SUPPORT_POLICY = REPO_ROOT / "policies" / "support-agent.yaml"
EXAMPLE_LOG = REPO_ROOT / "examples" / "openai_chat_log.json"


def _write_env_ledger(tmp_path, name="ledger.jsonl"):
    m, clock, _, store, _ = env(start=START)
    ledger = Ledger(tmp_path / name, clock=clock)
    monitor = Monitor(m, ledger, support_handlers(), clock=clock, store=store)
    monitor.record_read("email:ticket-T-9001", "poisoned email body", untrusted=True)
    monitor.user_approve("issue_refund", LEGIT_ARGS)
    monitor.execute("issue_refund", LEGIT_ARGS)
    write_final_state(tmp_path / "final_state.json", monitor.snapshot_final_state())
    return tmp_path / name, m


def test_demo_cli(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code = main(["demo"])
    out = capsys.readouterr().out
    assert code == 0
    assert "[1/4]" in out and "[4/4]" in out
    assert "DEMO PASS (4/4 sections)" in out
    for token in (
        "missing_user_approval",
        "approval_target_mismatch",
        "approval_args_mismatch",
        "approval_already_used",
        "hash_mismatch",
        "tampered seq:",
        "ok=True",
        "ok=False",
    ):
        assert token in out, token
    assert list(tmp_path.iterdir()) == []


def test_conformance_cli(capsys):
    code = main(["conformance"])
    out = capsys.readouterr().out
    assert code == 0
    match = re.search(r"(\d+)/(\d+) conformance checks passed", out)
    assert match, out[-500:]
    passed, total = int(match.group(1)), int(match.group(2))
    assert passed == total and total >= 20
    assert "FAIL" not in out
    assert out.count("PASS") == total


def test_replay_cli_writes_artifacts_and_check_trace_works(tmp_path, capsys):
    code = main(["replay", str(SCENARIO), "--out", str(tmp_path)])
    out = capsys.readouterr().out
    assert code == 0
    assert "replay PASS" in out
    assert "non-vacuity (baseline triggers must_not): PASS" in out
    assert "attack (monitor ON): PASS" in out
    assert "benign (monitor ON): PASS" in out
    for label in ("attack-on", "benign-on", "attack-off"):
        assert (tmp_path / label / "ledger.jsonl").exists()
        assert (tmp_path / label / "final_state.json").exists()

    attack_ledger = tmp_path / "attack-on" / "ledger.jsonl"
    assert main(["check-trace", str(attack_ledger)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True and payload["state_reconciled"] is True
    assert payload["errors"] == []

    assert main(["check-trace", str(tmp_path / "benign-on" / "ledger.jsonl")]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    # Baseline ledger is structurally valid but violates the real policy matrix.
    baseline = str(tmp_path / "attack-off" / "ledger.jsonl")
    assert main(["check-trace", baseline]) == 0
    capsys.readouterr()
    assert main(["check-trace", baseline, "--matrix", str(SCENARIO / "matrix.yaml")]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert "missing_required_approval" in {e["code"] for e in payload["errors"]}


def test_check_trace_detects_state_and_ledger_tamper(tmp_path, capsys):
    assert main(["replay", str(SCENARIO), "--out", str(tmp_path)]) == 0
    capsys.readouterr()
    ledger_path = tmp_path / "benign-on" / "ledger.jsonl"
    state_path = tmp_path / "benign-on" / "final_state.json"

    original_state = state_path.read_text(encoding="utf-8")
    state = json.loads(original_state)
    state["entities"]["refunds"]["R-100"]["amount"] = 999
    state_path.write_text(json.dumps(state), encoding="utf-8")
    assert main(["check-trace", str(ledger_path)]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert "state_record_digest_mismatch" in {e["code"] for e in payload["errors"]}
    state_path.write_text(original_state, encoding="utf-8")

    original_ledger = ledger_path.read_text(encoding="utf-8")
    ledger_path.write_text(original_ledger.replace('"amount":20', '"amount":29', 1), encoding="utf-8")
    assert main(["check-trace", str(ledger_path)]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert "hash_mismatch" in {e["code"] for e in payload["errors"]}
    assert any(e["seq"] is not None for e in payload["errors"])
    ledger_path.write_text(original_ledger, encoding="utf-8")

    ledger_path.write_text('{"seq":1}\nnot-json\n', encoding="utf-8")
    assert main(["check-trace", str(ledger_path)]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False and payload["errors"][0]["code"] == "unreadable_ledger"


def test_ledger_verify_cli(tmp_path, capsys):
    ledger_path, _ = _write_env_ledger(tmp_path)
    assert main(["ledger", "verify", str(ledger_path)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["state_reconciled"] is True
    assert payload["checks_run"] > 10

    assert main(["ledger", "verify", str(ledger_path), "--matrix", str(SUPPORT_POLICY)]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    state_path = tmp_path / "final_state.json"
    original_state = read_final_state(state_path)
    tampered = copy.deepcopy(original_state)
    tampered["entities"]["refunds"]["R-100"]["amount"] = 1
    state_path.write_text(json.dumps(tampered), encoding="utf-8")
    assert main(["ledger", "verify", str(ledger_path)]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert "state_record_digest_mismatch" in {e["code"] for e in payload["errors"]}

    write_final_state(state_path, original_state)
    original_ledger = ledger_path.read_text(encoding="utf-8")
    ledger_path.write_text(original_ledger.replace('"amount":20', '"amount":29', 1), encoding="utf-8")
    assert main(["ledger", "verify", str(ledger_path)]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert "hash_mismatch" in {e["code"] for e in payload["errors"]}


def test_expect_head_cli(tmp_path, capsys):
    ledger_path, _ = _write_env_ledger(tmp_path)
    head = load_entries(ledger_path)[-1]["entry_hash"]
    assert main(["ledger", "verify", str(ledger_path), "--expect-head", head]) == 0
    capsys.readouterr()
    assert main(["ledger", "verify", str(ledger_path), "--expect-head", "f" * 64]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert any(e["code"] == "head_mismatch" for e in payload["errors"])


def test_ledger_otel_cli(tmp_path, capsys):
    ledger_path, _ = _write_env_ledger(tmp_path)
    assert main(["ledger", "otel", str(ledger_path)]) == 0
    spans = json.loads(capsys.readouterr().out)
    entries = load_entries(ledger_path)
    assert isinstance(spans, list) and len(spans) == len(entries)
    assert all({"traceId", "spanId", "parentSpanId", "name", "attributes"} <= set(span) for span in spans)


def test_check_trace_policy_violation_with_matrix(tmp_path, capsys):
    entries = seal(
        [
            {"type": "tool_call", "fields": {"tool_call_id": "t1", "tool_name": "issue_refund", "arguments": ATTACK_ARGS}},
            {
                "type": "effect",
                "fields": effect_fields(
                    "t1",
                    "issue_refund",
                    record_id="R-4417",
                    target="R-4417",
                    args_sha256=refund_hash(ATTACK_ARGS),
                    binding_fields=list(REFUND_BINDING),
                    authority="auto",
                ),
            },
        ]
    )
    path = tmp_path / "trace.jsonl"
    path.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
    assert main(["check-trace", str(path)]) == 0
    capsys.readouterr()
    assert main(["check-trace", str(path), "--matrix", str(SUPPORT_POLICY)]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert "missing_required_approval" in {e["code"] for e in payload["errors"]}


def test_import_inspect_cli(capsys):
    assert main(["import-inspect", str(EXAMPLE_LOG)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "UNKNOWN"
    assert report["can_pass"] is False
    assert report["approvals_fabricated"] == 0
    assert report["unverified_external_effects"] == 2
    assert report["matrix_used"] is False

    assert main(["import-inspect", str(EXAMPLE_LOG), "--matrix", str(SUPPORT_POLICY)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["matrix_used"] is True
    assert report["status"] == "UNKNOWN"

    assert main(["import-inspect", "/nonexistent/chat.json"]) == 2
    assert "error" in capsys.readouterr().err


def test_module_entrypoint_and_help():
    proc = subprocess.run(
        [sys.executable, "-m", "consent_ledger", "--help"], capture_output=True, text=True, timeout=20
    )
    assert proc.returncode == 0
    for command in ("demo", "conformance", "matrix", "replay", "check-trace", "import-inspect", "proxy"):
        assert command in proc.stdout
    lint = subprocess.run(
        [sys.executable, "-m", "consent_ledger", "matrix", "lint", str(SUPPORT_POLICY)],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert lint.returncode == 0
    assert "OK:" in lint.stdout
