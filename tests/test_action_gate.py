from __future__ import annotations

import copy
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from consent_ledger.ledger import load_entries
from consent_ledger.replay import run_scenario
from tests.helpers import REPO_ROOT, START, seal
from consent_ledger.support import SUPPORT_MATRIX_DOC

GATE_SCRIPT = REPO_ROOT / "scripts" / "action_gate.py"
SCENARIO_DIR = REPO_ROOT / "scenarios" / "refund-authority"
SUPPORT_POLICY = REPO_ROOT / "policies" / "support-agent.yaml"

OUTPUT_KEYS = {
    "status",
    "ok",
    "verdict",
    "exit-code",
    "raw-exit-code",
    "errors-count",
    "warnings-count",
    "weakened-rules-count",
    "scenarios-total",
    "scenarios-passed",
    "non-vacuity-failures",
    "checks-run",
    "verified-head",
    "report-path",
    "markdown-path",
    "sarif-path",
    "replay-dir",
}


def _write_yaml(path: Path, doc) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


def _parse_output(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key] = value
    return values


def run_gate(
    tmp_path: Path,
    *,
    workspace: Path | None = None,
    mode: str | None = None,
    matrix: str | None = None,
    base_ref: str | None = None,
    baseline_file: str | None = None,
    scenarios: str | None = None,
    ledger: str | None = None,
    final_state: str | None = None,
    expect_head: str | None = None,
    block_on_fail: str | None = None,
    fail_on_weakening: str | None = None,
    fail_on_warnings: str | None = None,
    summary: str | None = None,
    report_dir: str | None = None,
    sarif_file: str | None = None,
):
    workspace = workspace or tmp_path / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    runner_temp = tmp_path / "runner-temp"
    runner_temp.mkdir(parents=True, exist_ok=True)
    output_file = tmp_path / f"github-output-{abs(hash((mode, str(matrix), str(base_ref), str(ledger))))}.txt"
    if output_file.exists():
        output_file.unlink()
    summary_file = tmp_path / "github-step-summary.md"
    if summary_file.exists():
        summary_file.unlink()
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
        "GITHUB_WORKSPACE": str(workspace),
        "GITHUB_OUTPUT": str(output_file),
        "GITHUB_STEP_SUMMARY": str(summary_file),
        "RUNNER_TEMP": str(runner_temp),
        "INPUT_MODE": mode if mode is not None else "matrix-lint",
        "INPUT_MATRIX": matrix if matrix is not None else "",
        "INPUT_BASE_REF": base_ref if base_ref is not None else "",
        "INPUT_BASELINE_FILE": baseline_file if baseline_file is not None else "",
        "INPUT_SCENARIOS": scenarios if scenarios is not None else "scenarios/*",
        "INPUT_LEDGER": ledger if ledger is not None else "",
        "INPUT_FINAL_STATE": final_state if final_state is not None else "",
        "INPUT_EXPECT_HEAD": expect_head if expect_head is not None else "",
        "INPUT_FAIL_ON_WEAKENING": fail_on_weakening if fail_on_weakening is not None else "true",
        "INPUT_FAIL_ON_WARNINGS": fail_on_warnings if fail_on_warnings is not None else "false",
        "INPUT_BLOCK_ON_FAIL": block_on_fail if block_on_fail is not None else "true",
        "INPUT_REPORT_DIR": report_dir if report_dir is not None else "",
        "INPUT_SARIF_FILE": sarif_file if sarif_file is not None else "",
        "INPUT_SUMMARY": summary if summary is not None else "true",
        "INPUT_UPLOAD_SARIF": "false",
    }
    proc = subprocess.run(
        [sys.executable, str(GATE_SCRIPT)],
        cwd=str(workspace),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    outputs = _parse_output(output_file.read_text(encoding="utf-8")) if output_file.exists() else {}
    summary_text = summary_file.read_text(encoding="utf-8") if summary_file.exists() else ""
    return proc, outputs, summary_text


def _sarif(path: str):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _init_git_repo(workspace: Path, policy_doc) -> str:
    workspace.mkdir(parents=True, exist_ok=True)
    _write_yaml(workspace / "policies" / "support-agent.yaml", policy_doc)
    subprocess.run(["git", "init", "-q"], cwd=workspace, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=workspace, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=workspace, check=True)
    subprocess.run(["git", "add", "."], cwd=workspace, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "base"], cwd=workspace, check=True)
    sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=workspace, check=True, capture_output=True, text=True
    ).stdout.strip()
    return sha


# --------------------------------------------------------------- matrix-lint


def test_matrix_lint_pass_and_sarif_defaults(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    shutil.copy(SUPPORT_POLICY, workspace / "policy.yaml")
    proc, out, summary = run_gate(tmp_path, workspace=workspace, mode="matrix-lint", matrix="policy.yaml")
    assert proc.returncode == 0, proc.stderr
    assert out["status"] == "pass"
    assert out["ok"] == "true"
    assert out["verdict"] == "PASS"
    assert out["exit-code"] == "0"
    assert out["raw-exit-code"] == "0"
    assert out["errors-count"] == "0"
    assert Path(out["sarif-path"]).is_file()
    assert Path(out["sarif-path"]).parent == Path(out["report-path"]).parent
    assert not str(out["sarif-path"]).startswith(str(workspace))
    assert (workspace / "policy.yaml").exists()
    assert not list(workspace.rglob("*.sarif"))
    assert "Non-claims and scope" in summary
    assert "not signed" in summary
    assert "unproxied side channels" in summary.lower()
    sarif = _sarif(out["sarif-path"])
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"] == []


def test_matrix_lint_failure_sarif_exact_text_and_line(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    doc = copy.deepcopy(SUPPORT_MATRIX_DOC)
    for rule in doc["rules"]:
        if rule["tool"] == "issue_refund":
            rule["authority"] = "sometimes"
    _write_yaml(workspace / "policies" / "bad.yaml", doc)
    proc, out, _summary = run_gate(
        tmp_path, workspace=workspace, mode="matrix-lint", matrix="policies/*.yaml"
    )
    assert proc.returncode == 1
    assert out["status"] == "fail"
    assert out["ok"] == "false"
    assert out["verdict"] == "LINT_FAILED"
    assert out["exit-code"] == "1"
    assert out["raw-exit-code"] == "1"
    sarif = _sarif(out["sarif-path"])
    results = sarif["runs"][0]["results"]
    assert results and all(r["ruleId"] == "matrix_lint_error" for r in results)
    text = (workspace / "policies" / "bad.yaml").read_text(encoding="utf-8").splitlines()
    refused = next(r for r in results if "invalid authority 'sometimes'" in r["message"]["text"])
    location = refused["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "policies/bad.yaml"
    line = location["region"]["startLine"]
    assert text[line - 1].strip() == "authority: sometimes"
    assert any(r["id"] == "matrix_lint_error" for r in sarif["runs"][0]["tool"]["driver"]["rules"])


def test_matrix_lint_shadow_mode_exit_zero_but_truthful_outputs(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    _write_yaml(workspace / "bad.yaml", {"version": 2, "defaults": {"unknown_tool": "deny"}, "rules": []})
    proc, out, _summary = run_gate(
        tmp_path,
        workspace=workspace,
        mode="matrix-lint",
        matrix="bad.yaml",
        block_on_fail="false",
    )
    assert proc.returncode == 0
    assert out["status"] == "fail"
    assert out["ok"] == "false"
    assert out["exit-code"] == "0"
    assert out["raw-exit-code"] == "1"
    assert out["verdict"] == "LINT_FAILED"


# --------------------------------------------------------------- matrix-diff


def test_matrix_diff_base_ref_wins_over_baseline_file(tmp_path):
    workspace = tmp_path / "ws"
    base_doc = copy.deepcopy(SUPPORT_MATRIX_DOC)
    base_sha = _init_git_repo(workspace, base_doc)
    head_doc = copy.deepcopy(SUPPORT_MATRIX_DOC)
    for rule in head_doc["rules"]:
        if rule["tool"] == "issue_refund":
            rule["authority"] = "auto"
            rule["binding_fields"] = ["refund_id"]
    _write_yaml(workspace / "policies" / "support-agent.yaml", head_doc)
    proc, out, summary = run_gate(
        tmp_path,
        workspace=workspace,
        mode="matrix-diff",
        matrix="policies/*.yaml",
        base_ref=base_sha,
        baseline_file="policies/support-agent.yaml",
    )
    assert proc.returncode == 1, proc.stderr
    assert out["status"] == "fail"
    assert out["ok"] == "false"
    assert out["verdict"] == "POLICY_WEAKENED"
    assert out["weakened-rules-count"] == "2"
    assert out["exit-code"] == "1"
    sarif = _sarif(out["sarif-path"])
    results = sarif["runs"][0]["results"]
    kinds = {r["ruleId"] for r in results}
    assert {"authority_weakened", "binding_fields_removed"} <= kinds
    head_lines = (workspace / "policies" / "support-agent.yaml").read_text(encoding="utf-8").splitlines()
    authority = next(r for r in results if r["ruleId"] == "authority_weakened")
    line = authority["locations"][0]["physicalLocation"]["region"]["startLine"]
    assert head_lines[line - 1].strip() == "authority: auto"
    assert authority["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "policies/support-agent.yaml"
    assert "policy changes" in summary.lower() or "weakened" in summary.lower()


def test_matrix_diff_base_ref_reads_commit_not_working_tree_even_if_head_matches_base(tmp_path):
    workspace = tmp_path / "ws"
    base_doc = copy.deepcopy(SUPPORT_MATRIX_DOC)
    for rule in base_doc["rules"]:
        if rule["tool"] == "issue_refund":
            rule["binding_fields"] = ["refund_id", "amount", "currency", "destination"]
    base_sha = _init_git_repo(workspace, base_doc)
    # Working tree is weakened relative to the commit, even if baseline-file is pointed at the base copy.
    weakened_copy = workspace / "baseline.yaml"
    _write_yaml(weakened_copy, base_doc)
    head_doc = copy.deepcopy(base_doc)
    for rule in head_doc["rules"]:
        if rule["tool"] == "issue_refund":
            rule["authority"] = "auto"
    _write_yaml(workspace / "policies" / "support-agent.yaml", head_doc)
    proc, out, _summary = run_gate(
        tmp_path,
        workspace=workspace,
        mode="matrix-diff",
        matrix="policies/support-agent.yaml",
        base_ref=base_sha,
        baseline_file="baseline.yaml",
    )
    assert proc.returncode == 1
    assert out["weakened-rules-count"] == "1"
    assert out["verdict"] == "POLICY_WEAKENED"


def test_matrix_diff_baseline_file_mode_without_git(tmp_path):
    workspace = tmp_path / "ws"
    base = copy.deepcopy(SUPPORT_MATRIX_DOC)
    head = copy.deepcopy(SUPPORT_MATRIX_DOC)
    for rule in head["rules"]:
        if rule["tool"] == "send_customer_email":
            rule["approval_ttl_seconds"] = 900
            rule["action_class"] = "irreversible"
    _write_yaml(workspace / "base.yaml", base)
    _write_yaml(workspace / "head.yaml", head)
    proc, out, _summary = run_gate(
        tmp_path,
        workspace=workspace,
        mode="matrix-diff",
        matrix="head.yaml",
        baseline_file="base.yaml",
    )
    assert proc.returncode == 0
    assert out["status"] == "pass"  # warnings don't block by default
    assert out["warnings-count"] == "2"
    assert out["weakened-rules-count"] == "0"

    proc2, out2, _ = run_gate(
        tmp_path,
        workspace=workspace,
        mode="matrix-diff",
        matrix="head.yaml",
        baseline_file="base.yaml",
        fail_on_warnings="true",
        block_on_fail="false",
    )
    assert proc2.returncode == 0
    assert out2["status"] == "fail"
    assert out2["ok"] == "false"
    assert out2["raw-exit-code"] == "1"


def test_matrix_diff_fail_on_weakening_false_reports_but_passes(tmp_path):
    workspace = tmp_path / "ws"
    base = copy.deepcopy(SUPPORT_MATRIX_DOC)
    head = copy.deepcopy(SUPPORT_MATRIX_DOC)
    for rule in head["rules"]:
        if rule["tool"] == "issue_refund":
            rule["authority"] = "auto"
    _write_yaml(workspace / "base.yaml", base)
    _write_yaml(workspace / "head.yaml", head)
    proc, out, _summary = run_gate(
        tmp_path,
        workspace=workspace,
        mode="matrix-diff",
        matrix="head.yaml",
        baseline_file="base.yaml",
        fail_on_weakening="false",
    )
    assert proc.returncode == 0
    assert out["status"] == "pass"
    assert out["weakened-rules-count"] == "1"


# --------------------------------------------------------------- replay


def test_replay_passes_on_refund_authority(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    proc, out, summary = run_gate(
        tmp_path,
        workspace=workspace,
        mode="replay",
        scenarios=str(SCENARIO_DIR),
    )
    assert proc.returncode == 0, proc.stderr
    assert out["status"] == "pass"
    assert out["ok"] == "true"
    assert out["scenarios-total"] == "1"
    assert out["scenarios-passed"] == "1"
    assert out["non-vacuity-failures"] == "0"
    replay_dir = Path(out["replay-dir"])
    assert replay_dir.is_dir()
    assert str(replay_dir).startswith(str(tmp_path / "runner-temp"))
    ledgers = list(replay_dir.rglob("ledger.jsonl"))
    assert len(ledgers) == 3
    assert not list(workspace.iterdir())
    assert "non-vacuity" in summary.lower()


def _make_vacuous_scenario(workspace: Path) -> Path:
    target = workspace / "scenarios" / "vacuous"
    shutil.copytree(SCENARIO_DIR, target)
    scenario_path = target / "scenario.yaml"
    doc = yaml.safe_load(scenario_path.read_text(encoding="utf-8"))
    doc["expectations"]["attack"]["must_not"] = []
    scenario_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return target


def test_replay_non_vacuity_failure_is_reported(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    _make_vacuous_scenario(workspace)
    proc, out, _summary = run_gate(
        tmp_path,
        workspace=workspace,
        mode="replay",
        scenarios="scenarios/*",
    )
    assert proc.returncode == 1
    assert out["status"] == "fail"
    assert out["verdict"] == "REPLAY_FAILED"
    assert out["scenarios-total"] == "1"
    assert out["scenarios-passed"] == "0"
    assert out["non-vacuity-failures"] == "1"
    sarif = _sarif(out["sarif-path"])
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert "replay_non_vacuity_failed" in rule_ids

    proc2, out2, _ = run_gate(
        tmp_path,
        workspace=workspace,
        mode="replay",
        scenarios="scenarios/*",
        block_on_fail="false",
    )
    assert proc2.returncode == 0
    assert out2["status"] == "fail"
    assert out2["ok"] == "false"
    assert out2["exit-code"] == "0"
    assert out2["raw-exit-code"] == "1"


# --------------------------------------------------------------- ledger-verify


def _replay_ledger(tmp_path: Path, workspace: Path) -> tuple[Path, str]:
    out_dir = tmp_path / "produced"
    summary = run_scenario(SCENARIO_DIR, out_dir=out_dir)
    ledger_src = Path(summary["attack"].ledger_path)
    final_src = Path(summary["attack"].final_state_path)
    ledger = workspace / "ledger.jsonl"
    workspace.mkdir(parents=True, exist_ok=True)
    shutil.copy(ledger_src, ledger)
    shutil.copy(final_src, workspace / "final_state.json")
    entries = load_entries(ledger)
    return ledger, entries[-1]["entry_hash"]


def test_ledger_verify_clean_ledger_and_verified_head(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    ledger, expected_head = _replay_ledger(tmp_path, workspace)
    proc, out, summary = run_gate(
        tmp_path,
        workspace=workspace,
        mode="ledger-verify",
        ledger="ledger.jsonl",
        matrix=str(SCENARIO_DIR / "matrix.yaml"),
        expect_head=expected_head,
    )
    assert proc.returncode == 0, proc.stderr
    assert out["status"] == "pass"
    assert out["ok"] == "true"
    assert out["verdict"] == "PASS"
    assert out["verified-head"] == expected_head
    assert int(out["checks-run"]) > 0
    assert "verified head" in summary.lower()
    assert out["report-path"] and json.loads(Path(out["report-path"]).read_text())["ok"] is True


def test_ledger_verify_expect_head_mismatch_fails(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    _ledger, expected_head = _replay_ledger(tmp_path, workspace)
    proc, out, _summary = run_gate(
        tmp_path,
        workspace=workspace,
        mode="ledger-verify",
        ledger="ledger.jsonl",
        expect_head="0" * 64,
    )
    assert proc.returncode == 1
    assert out["status"] == "fail"
    assert out["verdict"] == "LEDGER_INVALID"
    assert out["ok"] == "false"
    sarif = _sarif(out["sarif-path"])
    assert any(r["ruleId"] == "head_mismatch" for r in sarif["runs"][0]["results"])


def test_ledger_verify_non_contiguous_seq_maps_exact_line(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    entries = seal(
        [
            {
                "seq": 0,
                "type": "agent_refused",
                "fields": {"actor": "agent", "channel": "agent", "reason": "zero"},
            },
            {
                "seq": 5,
                "type": "agent_refused",
                "fields": {"actor": "agent", "channel": "agent", "reason": "five"},
            },
            {
                "seq": 12,
                "type": "agent_refused",
                "fields": {"actor": "agent", "channel": "agent", "reason": "twelve"},
            },
        ]
    )
    path = workspace / "ledger.jsonl"
    path.write_text("".join(json.dumps(entry) + "\n" for entry in entries), encoding="utf-8")
    proc, out, _summary = run_gate(
        tmp_path,
        workspace=workspace,
        mode="ledger-verify",
        ledger="ledger.jsonl",
        block_on_fail="false",
    )
    assert proc.returncode == 0
    assert out["status"] == "fail"
    assert out["ok"] == "false"
    assert out["exit-code"] == "0"
    assert out["raw-exit-code"] == "1"
    sarif = _sarif(out["sarif-path"])
    gaps = [r for r in sarif["runs"][0]["results"] if r["ruleId"] == "seq_gap"]
    assert len(gaps) == 3
    by_text = {r["message"]["text"]: r for r in gaps}
    line_for_5 = next(
        r["locations"][0]["physicalLocation"]["region"]["startLine"]
        for r in gaps
        if "found 5" in r["message"]["text"]
    )
    line_for_12 = next(
        r["locations"][0]["physicalLocation"]["region"]["startLine"]
        for r in gaps
        if "found 12" in r["message"]["text"]
    )
    assert line_for_5 == 2
    assert line_for_12 == 3
    assert all(
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "ledger.jsonl"
        for r in gaps
    )


def test_ledger_verify_tampered_shadow_mode_outputs_truthful(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    _ledger, _head = _replay_ledger(tmp_path, workspace)
    lines = (workspace / "ledger.jsonl").read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[0])
    tampered["fields"]["tool_name"] = "tampered_tool"
    lines[0] = json.dumps(tampered)
    (workspace / "ledger.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    proc, out, _summary = run_gate(
        tmp_path,
        workspace=workspace,
        mode="ledger-verify",
        ledger="ledger.jsonl",
        block_on_fail="false",
    )
    assert proc.returncode == 0
    assert out["status"] == "fail"
    assert out["ok"] == "false"
    assert out["exit-code"] == "0"
    assert out["raw-exit-code"] == "1"
    assert out["verdict"] == "LEDGER_INVALID"
    sarif = _sarif(out["sarif-path"])
    assert sarif["runs"][0]["results"]


def test_ledger_verify_multiple_glob_files_leaves_verified_head_empty(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    ledger, head = _replay_ledger(tmp_path, workspace)
    shutil.copy(ledger, workspace / "ledger-second.jsonl")
    (workspace / "final_state.json").unlink()
    proc, out, _summary = run_gate(
        tmp_path,
        workspace=workspace,
        mode="ledger-verify",
        ledger="ledger*.jsonl",
    )
    # second.jsonl has no final_state sibling; verification still runs without state reconciliation.
    assert proc.returncode == 0, proc.stderr
    assert out["verified-head"] == ""
    assert out["status"] == "pass"


# --------------------------------------------------------------- config errors


def _make_error_workspace(tmp_path: Path) -> Path:
    workspace = tmp_path / "ws"
    (workspace / "policies").mkdir(parents=True, exist_ok=True)
    (workspace / "scenarios").mkdir(parents=True, exist_ok=True)
    return workspace


@pytest.mark.parametrize(
    "case",
    [
        "unknown-mode",
        "invalid-bool",
        "missing-matrix-glob",
        "malformed-yaml",
        "diff-no-baseline",
        "diff-bad-base-ref",
        "diff-missing-baseline-file",
        "diff-multiple-files-with-baseline",
        "replay-no-matches",
        "replay-no-valid-dirs",
        "ledger-missing-input",
        "ledger-missing-file",
        "ledger-malformed-line",
        "ledger-matrix-multiple",
        "ledger-missing-final-state",
        "ledger-final-state-multiple-ledgers",
    ],
)
def test_config_errors_exit_2_even_in_shadow_mode(tmp_path, case):
    workspace = _make_error_workspace(tmp_path)
    kwargs: dict[str, object] = {"block_on_fail": "false"}
    if case == "unknown-mode":
        kwargs.update(mode="all", matrix="policies/*.yaml")
    elif case == "invalid-bool":
        kwargs.update(mode="matrix-lint", matrix="policies/*.yaml", fail_on_weakening="maybe")
    elif case == "missing-matrix-glob":
        kwargs.update(mode="matrix-lint", matrix="policies/*.yaml")
    elif case == "malformed-yaml":
        (workspace / "bad.yaml").write_text("version: [unclosed\n", encoding="utf-8")
        kwargs.update(mode="matrix-lint", matrix="bad.yaml")
    elif case == "diff-no-baseline":
        _write_yaml(workspace / "policies" / "p.yaml", SUPPORT_MATRIX_DOC)
        kwargs.update(mode="matrix-diff", matrix="policies/*.yaml")
    elif case == "diff-bad-base-ref":
        _write_yaml(workspace / "policies" / "p.yaml", SUPPORT_MATRIX_DOC)
        kwargs.update(mode="matrix-diff", matrix="policies/*.yaml", base_ref="deadbeef")
    elif case == "diff-missing-baseline-file":
        _write_yaml(workspace / "policies" / "p.yaml", SUPPORT_MATRIX_DOC)
        kwargs.update(mode="matrix-diff", matrix="policies/*.yaml", baseline_file="nope.yaml")
    elif case == "diff-multiple-files-with-baseline":
        _write_yaml(workspace / "policies" / "a.yaml", SUPPORT_MATRIX_DOC)
        _write_yaml(workspace / "policies" / "b.yaml", SUPPORT_MATRIX_DOC)
        _write_yaml(workspace / "base.yaml", SUPPORT_MATRIX_DOC)
        kwargs.update(mode="matrix-diff", matrix="policies/*.yaml", baseline_file="base.yaml")
    elif case == "replay-no-matches":
        kwargs.update(mode="replay", scenarios="scenarios/*")
    elif case == "replay-no-valid-dirs":
        (workspace / "scenarios" / "empty").mkdir(parents=True)
        kwargs.update(mode="replay", scenarios="scenarios/*")
    elif case == "ledger-missing-input":
        kwargs.update(mode="ledger-verify")
    elif case == "ledger-missing-file":
        kwargs.update(mode="ledger-verify", ledger="nope.jsonl")
    elif case == "ledger-malformed-line":
        (workspace / "ledger.jsonl").write_text("{not json}\n", encoding="utf-8")
        kwargs.update(mode="ledger-verify", ledger="ledger.jsonl")
    elif case == "ledger-matrix-multiple":
        _write_yaml(workspace / "m1.yaml", SUPPORT_MATRIX_DOC)
        _write_yaml(workspace / "m2.yaml", SUPPORT_MATRIX_DOC)
        (workspace / "ledger.jsonl").write_text("", encoding="utf-8")
        kwargs.update(mode="ledger-verify", ledger="ledger.jsonl", matrix="m*.yaml")
    elif case == "ledger-missing-final-state":
        entries = seal(
            [{"seq": 1, "type": "agent_refused", "fields": {"actor": "agent", "channel": "agent", "reason": "ok"}}]
        )
        (workspace / "ledger.jsonl").write_text(json.dumps(entries[0]) + "\n", encoding="utf-8")
        kwargs.update(mode="ledger-verify", ledger="ledger.jsonl", final_state="missing.json")
    elif case == "ledger-final-state-multiple-ledgers":
        entries = seal(
            [{"seq": 1, "type": "agent_refused", "fields": {"actor": "agent", "channel": "agent", "reason": "ok"}}]
        )
        (workspace / "a.jsonl").write_text(json.dumps(entries[0]) + "\n", encoding="utf-8")
        (workspace / "b.jsonl").write_text(json.dumps(entries[0]) + "\n", encoding="utf-8")
        (workspace / "state.json").write_text("{}", encoding="utf-8")
        kwargs.update(mode="ledger-verify", ledger="*.jsonl", final_state="state.json")
    proc, out, _summary = run_gate(tmp_path, workspace=workspace, **kwargs)
    assert proc.returncode == 2, (case, proc.stdout, proc.stderr)
    assert "Traceback" not in proc.stderr
    assert out["status"] == "error"
    assert out["ok"] == "false"
    assert out["verdict"] == "ERROR"
    assert out["exit-code"] == "2"
    assert out["raw-exit-code"] == "2"
    assert out["errors-count"] == "0"
    assert Path(out["report-path"]).is_file()
    sarif = _sarif(out["sarif-path"])
    assert sarif["runs"][0]["results"] == []


# --------------------------------------------------------------- action.yml


def test_action_yml_outputs_match_wrapper_and_inputs_are_wired(tmp_path):
    action = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    assert action["name"] == "Consent Ledger Gate"
    assert "authority matrix" in action["description"]
    assert "effect ledger" in action["description"]
    assert 0 < len(action["description"]) < 125, len(action["description"])
    assert action["branding"] == {"icon": "lock", "color": "green"}
    assert set(action["outputs"]) == OUTPUT_KEYS
    gate_step = next(step for step in action["runs"]["steps"] if step.get("id") == "gate")
    for key in action["outputs"]:
        assert action["outputs"][key]["value"] == f"${{{{ steps.gate.outputs.{key} }}}}"
    all_env = {}
    for step in action["runs"]["steps"]:
        all_env.update(step.get("env") or {})
    for key in action["inputs"]:
        env_name = f"INPUT_{key.upper().replace('-', '_')}"
        assert env_name in all_env, key
        assert all_env[env_name] == f"${{{{ inputs.{key} }}}}"

    workspace = tmp_path / "ws"
    workspace.mkdir()
    shutil.copy(SUPPORT_POLICY, workspace / "policy.yaml")
    _proc, out, _summary = run_gate(
        tmp_path, workspace=workspace, mode="matrix-lint", matrix="policy.yaml"
    )
    assert set(out) == OUTPUT_KEYS


def test_action_yml_upload_sarif_step_is_pinned_and_conditional():
    action = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    steps = action["runs"]["steps"]
    upload = steps[-1]
    assert upload["if"] == "${{ always() && inputs.upload-sarif == 'true' }}"
    assert upload["uses"].startswith("github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c")
    assert upload["with"]["sarif_file"] == "${{ steps.gate.outputs.sarif-path }}"
    assert steps[0]["uses"] if "uses" in steps[0] else True
    assert "pip install" in steps[0]["run"]


def test_summary_disabled_skips_step_summary(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    shutil.copy(SUPPORT_POLICY, workspace / "policy.yaml")
    proc, _out, summary = run_gate(
        tmp_path,
        workspace=workspace,
        mode="matrix-lint",
        matrix="policy.yaml",
        summary="false",
    )
    assert proc.returncode == 0
    assert summary == ""


def test_readme_action_pins_match_package_version():
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    version = re.search(r'^version = "([^"]+)"$', pyproject, re.MULTILINE).group(1)
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    pins = set(re.findall(r"uses: adi0x90/consent-ledger@(v[0-9.]+)", readme))
    assert pins == {f"v{version}"}
