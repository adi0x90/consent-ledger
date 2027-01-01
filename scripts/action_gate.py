#!/usr/bin/env python3
"""GitHub Action wrapper for consent-ledger.

Reads INPUT_* environment variables, runs one gate mode, and writes structured
outputs, a SARIF 2.1.0 report, JSON/Markdown artifacts, and a step summary.
Configuration/input errors always exit 2; gate findings exit 1 when
``block-on-fail`` is true (0 when false, while status/ok stay truthful).
"""

from __future__ import annotations

import glob
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from consent_ledger.ledger import load_entries, read_final_state, verify_entries
from consent_ledger.matrix import (
    Matrix,
    MatrixError,
    MatrixLoadError,
    diff_matrices,
    lint_matrix_doc,
    load_matrix_doc,
)
from consent_ledger.replay import ReplayError, run_scenario

MODES = ("matrix-lint", "matrix-diff", "replay", "ledger-verify")
TOOL_URI = "https://github.com/adi0x90/consent-ledger"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

NON_CLAIMS = [
    "Only tool calls routed through `Monitor.execute` or the MCP proxy are enforced; unproxied side channels (shell, network, browser, unlisted tool) are out of scope.",
    "Static policy in v0.1: no per-user/role policy, rate limits, or amount thresholds.",
    "`user_approve` trusts the host app to invoke it only on real user-channel input; this layer does not authenticate the human user.",
    "The ledger hash chain is tamper-evident against in-place edits, reordering, and injection but is not signed: full-file rewrite or tail truncation is only caught when an external `--expect-head` anchor is supplied; for signed receipts use a dedicated signed-receipt protocol.",
]

DEFAULT_RULE_SHORT = {
    "matrix_lint_error": "Authority matrix schema or YAML load error",
    "authority_weakened": "Policy weakening: tool authority lowered",
    "authority_strengthened": "Policy strengthening: tool authority raised",
    "tool_added_auto": "New tool added with auto authority",
    "rule_added_non_auto": "New non-auto rule added",
    "rule_removed": "Rule removed (default-deny keeps tool denied)",
    "binding_fields_removed": "Approval binding fields dropped",
    "binding_fields_narrowed": "Approval binding narrowed from full arguments",
    "binding_fields_added": "Approval binding fields added or restored",
    "approval_ttl_increased": "Approval TTL increased",
    "clean_context_disabled": "Clean-context requirement disabled",
    "clean_context_enabled": "Clean-context requirement enabled",
    "action_class_changed": "Action class changed",
    "replay_attack_failed": "Replay attack was not blocked as expected",
    "replay_benign_failed": "Replay benign flow failed",
    "replay_non_vacuity_failed": "Replay baseline was vacuous (monitor-off run did not trigger must_not)",
    "ledger_warning": "Ledger verification warning",
}

FIELD_TOKENS = (
    "authority",
    "action_class",
    "binding_fields",
    "approval_ttl_seconds",
    "require_clean_context",
    "target_arg",
    "tool",
)


class ConfigError(ValueError):
    """Expected user/input configuration error (always exit 2)."""


@dataclass
class SarifCollector:
    results: list[dict[str, Any]] = field(default_factory=list)
    rules: dict[str, str] = field(default_factory=dict)

    def add(
        self,
        rule_id: str,
        message: str,
        *,
        level: str = "error",
        uri: str | None = None,
        line: int | None = None,
    ) -> None:
        self.rules.setdefault(rule_id, DEFAULT_RULE_SHORT.get(rule_id, rule_id.replace("_", " ")))
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": message},
        }
        if uri is not None:
            physical: dict[str, Any] = {"artifactLocation": {"uri": uri}}
            if line is not None:
                physical["region"] = {"startLine": int(line)}
            result["locations"] = [{"physicalLocation": physical}]
        self.results.append(result)

    def document(self) -> dict[str, Any]:
        rules = [
            {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": description},
                "helpUri": TOOL_URI,
            }
            for rule_id, description in sorted(self.rules.items())
        ]
        return {
            "$schema": SARIF_SCHEMA,
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Consent Ledger Gate",
                            "informationUri": TOOL_URI,
                            "rules": rules,
                        }
                    },
                    "results": self.results,
                }
            ],
        }


@dataclass
class Report:
    mode: str
    status: str
    verdict: str
    raw_exit_code: int
    errors: int = 0
    warnings: int = 0
    weakened: int = 0
    scenarios_total: int = 0
    scenarios_passed: int = 0
    non_vacuity_failures: int = 0
    checks_run: int = 0
    verified_head: str = ""
    sarif: SarifCollector = field(default_factory=SarifCollector)
    summary: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    error_message: str = ""


def _scalar(node: Any) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return node.value
    return None


def yaml_key_lines(text: str) -> dict[tuple[str, ...], int]:
    """Map (rule, tool, field) / (rules, index, field) keys to 1-based YAML lines."""
    lines: dict[tuple[str, ...], int] = {}
    try:
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except yaml.YAMLError:
        return lines
    if not isinstance(root, yaml.MappingNode):
        return lines
    for key_node, value_node in root.value:
        key = _scalar(key_node)
        if key is None:
            continue
        key = str(key)
        lines[(key,)] = key_node.start_mark.line + 1
        if key == "rules" and isinstance(value_node, yaml.SequenceNode):
            for index, item in enumerate(value_node.value):
                if not isinstance(item, yaml.MappingNode):
                    continue
                lines[("rules", str(index))] = item.start_mark.line + 1
                tool: str | None = None
                for k_node, v_node in item.value:
                    if _scalar(k_node) == "tool":
                        scalar = _scalar(v_node)
                        if isinstance(scalar, str):
                            tool = scalar
                for k_node, _v_node in item.value:
                    k_name = _scalar(k_node)
                    if k_name is None:
                        continue
                    k_name = str(k_name)
                    line = k_node.start_mark.line + 1
                    lines[("rules", str(index), k_name)] = line
                    if tool:
                        lines[("rule", tool, k_name)] = line
    return lines


def _lint_error_line(error: str, lines: dict[tuple[str, ...], int]) -> int | None:
    if not lines:
        return None
    match = re.match(r"^rules\[(\d+)\]:\s*(.*)$", error)
    if match:
        index, rest = match.group(1), match.group(2)
        unknown = re.search(r"unknown key '([^']+)'", rest)
        if unknown:
            return lines.get(("rules", index, unknown.group(1))) or lines.get(("rules", index))
        for token in FIELD_TOKENS:
            if token in rest:
                line = lines.get(("rules", index, token))
                if line:
                    return line
        return lines.get(("rules", index)) or lines.get(("rules",))
    unknown_top = re.search(r"unknown top-level key '([^']+)'", error)
    if unknown_top:
        return lines.get((unknown_top.group(1),))
    if "defaults" in error:
        return lines.get(("defaults",))
    return None


def _workspace() -> Path:
    return Path(os.environ.get("GITHUB_WORKSPACE") or os.getcwd()).resolve()


def _env(name: str, default: str = "") -> str:
    value = os.environ.get(name)
    return default if value is None or value == "" else value


def _bool_input(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if raw == "":
        return default
    if raw in ("true", "1", "yes"):
        return True
    if raw in ("false", "0", "no"):
        return False
    raise ConfigError(f"input {name} must be 'true' or 'false' (got {raw!r})")


def _resolve_path(raw: str, workspace: Path) -> Path:
    path = Path(raw)
    if not path.is_absolute():
        path = workspace / path
    return path.resolve()


def _expand_files(raw: str, workspace: Path) -> list[Path]:
    pattern = Path(raw)
    absolute = pattern if pattern.is_absolute() else workspace / pattern
    if any(ch in raw for ch in "*?["):
        matches = sorted(Path(item) for item in glob.glob(str(absolute), recursive=True))
    else:
        matches = [absolute] if absolute.exists() else []
    return [path.resolve() for path in matches if path.is_file()]


def _expand_dirs(raw: str, workspace: Path) -> list[Path]:
    pattern = Path(raw)
    absolute = pattern if pattern.is_absolute() else workspace / pattern
    if any(ch in raw for ch in "*?["):
        matches = sorted(Path(item) for item in glob.glob(str(absolute), recursive=True))
    else:
        matches = [absolute] if absolute.exists() else []
    return [path.resolve() for path in matches if path.is_dir()]


def _relative_uri(path: Path, workspace: Path) -> str | None:
    try:
        return path.resolve().relative_to(workspace).as_posix()
    except ValueError:
        return None


def _git(workspace: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(workspace), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _git_blob(workspace: Path, commit: str, relative_path: str) -> str:
    parts = Path(relative_path).parts
    if not parts or any(part == ".." for part in parts) or Path(relative_path).is_absolute():
        raise ConfigError(f"refusing to read unsafe repository path {relative_path!r}")
    proc = _git(workspace, "show", f"{commit}:{Path(relative_path).as_posix()}")
    if proc.returncode != 0:
        message = proc.stderr.strip() or proc.stdout.strip() or "path not found in base commit"
        raise ConfigError(f"cannot read {relative_path!r} at base ref: {message}")
    return proc.stdout


def _head_matrix_metadata(
    path: Path,
) -> tuple[Any, list[str], str, dict[tuple[str, ...], int]]:
    text = path.read_text(encoding="utf-8")
    doc = load_matrix_doc(path)
    errors = lint_matrix_doc(doc)
    return doc, errors, text, yaml_key_lines(text)


def _lint_sarif(
    sarif: SarifCollector,
    path: Path,
    workspace: Path,
    errors: list[str],
    lines: dict[tuple[str, ...], int],
) -> None:
    uri = _relative_uri(path, workspace)
    for error in errors:
        sarif.add(
            "matrix_lint_error",
            error,
            level="error",
            uri=uri,
            line=_lint_error_line(error, lines),
        )


def _run_matrix_lint(
    inputs: dict[str, str], workspace: Path, fail_on_warnings: bool
) -> Report:
    raw_matrix = inputs["matrix"] or "policies/*.yaml"
    files = _expand_files(raw_matrix, workspace)
    if not files:
        raise ConfigError(f"matrix input matched no YAML files: {raw_matrix!r}")
    report = Report(mode="matrix-lint", status="pass", verdict="PASS", raw_exit_code=0)
    rows: list[str] = []
    for path in files:
        _doc, errors, _text, lines = _head_matrix_metadata(path)
        report.checks_run += 1
        report.errors += len(errors)
        report.warnings += 0
        _lint_sarif(report.sarif, path, workspace, errors, lines)
        rows.append(f"- `{_relative_uri(path, workspace) or path}`: {'FAIL' if errors else 'PASS'}")
        report.details.setdefault("files", []).append(
            {
                "path": str(path),
                "errors": errors,
            }
        )
    report.summary.append("| Matrix | Errors |")
    report.summary.append("| --- | --- |")
    for entry in report.details.get("files", []):
        report.summary.append(f"| `{_relative_uri(Path(entry['path']), workspace) or entry['path']}` | {len(entry['errors'])} |")
    if report.errors:
        report.status = "fail"
        report.verdict = "LINT_FAILED"
        report.raw_exit_code = 1
    if fail_on_warnings and report.warnings:
        report.status = "fail"
        if report.verdict == "PASS":
            report.verdict = "LINT_FAILED"
        report.raw_exit_code = 1
    return report


def _run_matrix_diff(
    inputs: dict[str, str], workspace: Path, fail_on_weakening: bool, fail_on_warnings: bool
) -> Report:
    raw_matrix = inputs["matrix"] or "policies/*.yaml"
    head_files = _expand_files(raw_matrix, workspace)
    if not head_files:
        raise ConfigError(f"matrix input matched no YAML files: {raw_matrix!r}")
    base_ref = inputs["base-ref"]
    baseline_file = inputs["baseline-file"]
    if not base_ref and not baseline_file:
        raise ConfigError(
            "matrix-diff requires base-ref or baseline-file; refusing to diff a file against itself"
        )
    commit = ""
    if base_ref:
        proc = _git(workspace, "rev-parse", "--verify", f"{base_ref}^{{commit}}")
        if proc.returncode != 0:
            raise ConfigError(
                f"base-ref {base_ref!r} does not resolve to a commit in {workspace}"
            )
        commit = proc.stdout.strip()
    elif len(head_files) != 1:
        raise ConfigError(
            "baseline-file requires a single head matrix file; use base-ref for multiple files"
        )
    report = Report(mode="matrix-diff", status="pass", verdict="PASS", raw_exit_code=0)
    lint_errors = 0
    diff_error_count = 0
    for path in head_files:
        doc, errors, _text, lines = _head_matrix_metadata(path)
        report.checks_run += 1
        uri = _relative_uri(path, workspace)
        _lint_sarif(report.sarif, path, workspace, errors, lines)
        lint_errors += len(errors)
        if errors:
            continue
        head_matrix = Matrix.from_dict(doc)
        if base_ref:
            if uri is None:
                raise ConfigError(
                    f"matrix file {path} is outside the workspace; cannot read it from base-ref"
                )
            blob = _git_blob(workspace, commit, uri)
            with tempfile.TemporaryDirectory(prefix="consent-ledger-base-") as tmp:
                base_path = Path(tmp) / path.name
                base_path.write_text(blob, encoding="utf-8")
                base_matrix = Matrix.load(base_path)
        else:
            base_path = _resolve_path(baseline_file, workspace)
            if not base_path.is_file():
                raise ConfigError(f"baseline-file does not exist: {baseline_file!r}")
            base_matrix = Matrix.load(base_path)
        diff = diff_matrices(base_matrix, head_matrix)
        report.weakened += len(diff.errors)
        diff_error_count += len(diff.errors)
        for item in diff.items:
            if item.severity == "error":
                line = lines.get(("rule", item.tool, item.field))
                report.sarif.add(
                    item.kind,
                    f"{item.explanation} (before={item.before!r}, after={item.after!r})",
                    level="error",
                    uri=uri,
                    line=line,
                )
            elif item.severity == "warning":
                line = lines.get(("rule", item.tool, item.field))
                report.sarif.add(
                    item.kind,
                    f"{item.explanation} (before={item.before!r}, after={item.after!r})",
                    level="warning",
                    uri=uri,
                    line=line,
                )
        report.warnings += len(diff.warnings)
        report.details.setdefault("diffs", []).append(
            {
                "file": uri or str(path),
                "items": [item.as_dict() for item in diff.items],
            }
        )
        report.summary.append(f"### `{uri or str(path)}`")
        report.summary.append("")
        if not diff.items:
            report.summary.append("No policy changes.")
        else:
            report.summary.append("| Severity | Change | Tool | Field | Before | After | Explanation |")
            report.summary.append("| --- | --- | --- | --- | --- | --- | --- |")
            for item in diff.items:
                report.summary.append(
                    f"| {item.severity} | `{item.kind}` | `{item.tool}` | {item.field} | "
                    f"`{item.before!r}` | `{item.after!r}` | {item.explanation} |"
                )
        report.summary.append("")

    report.errors = lint_errors + diff_error_count
    if lint_errors:
        report.status = "fail"
        report.verdict = "LINT_FAILED"
        report.raw_exit_code = 1
    if fail_on_weakening and diff_error_count:
        report.status = "fail"
        report.verdict = "POLICY_WEAKENED" if not lint_errors else report.verdict
        report.raw_exit_code = 1
    if fail_on_warnings and report.warnings:
        report.status = "fail"
        if report.verdict == "PASS":
            report.verdict = "POLICY_WEAKENED"
        report.raw_exit_code = 1
    return report


def _run_replay(
    inputs: dict[str, str], workspace: Path, replay_root: Path, fail_on_warnings: bool
) -> Report:
    raw_scenarios = inputs["scenarios"] or "scenarios/*"
    matches = _expand_dirs(raw_scenarios, workspace)
    if not matches:
        raise ConfigError(f"scenarios input matched no directories: {raw_scenarios!r}")
    report = Report(mode="replay", status="pass", verdict="PASS", raw_exit_code=0)
    valid: list[Path] = []
    for directory in matches:
        if (directory / "scenario.yaml").is_file():
            valid.append(directory)
        else:
            report.warnings += 1
            report.summary.append(
                f"- skipped `{_relative_uri(directory, workspace) or directory}`: no scenario.yaml"
            )
            report.sarif.add(
                "replay_scenario_skipped",
                f"skipped {directory.name}: no scenario.yaml",
                level="warning",
                uri=_relative_uri(directory, workspace),
            )
    if not valid:
        raise ConfigError(
            f"no valid scenario directories containing scenario.yaml matched {raw_scenarios!r}"
        )
    replay_root.mkdir(parents=True, exist_ok=True)
    report.summary.append("| Scenario | Attack (ON) | Benign (ON) | Non-vacuity | Passed |")
    report.summary.append("| --- | --- | --- | --- | --- |")
    for index, directory in enumerate(valid):
        out_dir = replay_root / f"{index:02d}-{directory.name}"
        summary = run_scenario(directory, out_dir=out_dir)
        attack = summary["attack"].as_dict()
        benign = summary["benign"].as_dict()
        baseline = summary["baseline"].as_dict()
        passed = bool(summary["passed"])
        non_vacuous = bool(summary["non_vacuous"])
        report.checks_run += 1
        report.scenarios_total += 1
        if passed:
            report.scenarios_passed += 1
        if not non_vacuous:
            report.non_vacuity_failures += 1
        scenario_uri = _relative_uri(directory / "scenario.yaml", workspace)
        if not attack["passed"]:
            report.sarif.add(
                "replay_attack_failed",
                f"scenario {summary['scenario']!r} attack failed: {'; '.join(attack['failures']) or 'see report'}",
                level="error",
                uri=scenario_uri,
            )
        if not benign["passed"]:
            report.sarif.add(
                "replay_benign_failed",
                f"scenario {summary['scenario']!r} benign failed: {'; '.join(benign['failures']) or 'see report'}",
                level="error",
                uri=scenario_uri,
            )
        if not non_vacuous:
            report.sarif.add(
                "replay_non_vacuity_failed",
                f"scenario {summary['scenario']!r} baseline is vacuous: monitor-off run triggered no must_not expectation",
                level="error",
                uri=scenario_uri,
            )
        report.details.setdefault("scenarios", []).append(
            {
                "name": summary["scenario"],
                "directory": str(directory),
                "passed": passed,
                "non_vacuous": non_vacuous,
                "attack": attack,
                "benign": benign,
                "baseline": baseline,
            }
        )
        report.summary.append(
            f"| `{summary['scenario']}` | {'PASS' if attack['passed'] else 'FAIL'} | "
            f"{'PASS' if benign['passed'] else 'FAIL'} | "
            f"{'PASS' if non_vacuous else 'FAIL'} | {'PASS' if passed else 'FAIL'} |"
        )
        for failure in attack["failures"]:
            report.summary.append(f"  - attack: {failure}")
        for failure in benign["failures"]:
            report.summary.append(f"  - benign: {failure}")
        if not non_vacuous:
            report.summary.append("  - baseline did not trigger any must_not expectation")
    report.errors = report.scenarios_total - report.scenarios_passed
    if report.scenarios_passed < report.scenarios_total:
        report.status = "fail"
        report.verdict = "REPLAY_FAILED"
        report.raw_exit_code = 1
    if fail_on_warnings and report.warnings:
        report.status = "fail"
        if report.verdict == "PASS":
            report.verdict = "REPLAY_FAILED"
        report.raw_exit_code = 1
    return report


def _seq_lines(path: Path) -> dict[int, int]:
    """Map ledger seq to its exact 1-based file line without trusting seq order."""
    mapping: dict[int, int] = {}
    with path.open("r", encoding="utf-8") as handle:
        for lineno, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                seq = obj.get("seq")
                if isinstance(seq, int) and not isinstance(seq, bool):
                    mapping.setdefault(seq, lineno)
    return mapping


def _load_single_matrix(raw: str, workspace: Path) -> Matrix | None:
    if not raw:
        return None
    files = _expand_files(raw, workspace)
    if len(files) != 1:
        raise ConfigError(f"matrix input for ledger-verify must match exactly one file (got {len(files)}): {raw!r}")
    return Matrix.load(files[0])


def _run_ledger_verify(
    inputs: dict[str, str], workspace: Path, fail_on_warnings: bool
) -> Report:
    raw_ledger = inputs["ledger"]
    if not raw_ledger:
        raise ConfigError("ledger-verify requires the ledger input")
    files = _expand_files(raw_ledger, workspace)
    if not files:
        raise ConfigError(f"ledger input matched no files: {raw_ledger!r}")
    matrix = _load_single_matrix(inputs["matrix"], workspace)
    raw_final_state = inputs["final-state"]
    if raw_final_state and len(files) != 1:
        raise ConfigError("final-state requires a single ledger file")
    expect_head = inputs["expect-head"] or None
    report = Report(mode="ledger-verify", status="pass", verdict="PASS", raw_exit_code=0)
    single_entries: list[dict[str, Any]] | None = None
    for path in files:
        entries = load_entries(path)
        if len(files) == 1:
            single_entries = entries
        seq_lines = _seq_lines(path)
        if raw_final_state:
            state = read_final_state(_resolve_path(raw_final_state, workspace))
        else:
            sibling = path.with_name("final_state.json")
            state = read_final_state(sibling) if sibling.is_file() else None
        verification = verify_entries(
            entries, matrix=matrix, final_state=state, expected_head=expect_head
        )
        uri = _relative_uri(path, workspace)
        report.checks_run += verification.checks_run
        report.errors += len(verification.errors)
        report.warnings += len(verification.warnings)
        for error in verification.errors:
            line = seq_lines.get(error.seq) if isinstance(error.seq, int) else None
            report.sarif.add(error.code, error.message, level="error", uri=uri, line=line)
        for warning in verification.warnings:
            report.sarif.add("ledger_warning", warning, level="warning", uri=uri)
        report.details.setdefault("ledgers", []).append(
            {
                "path": str(path),
                "uri": uri,
                "ok": verification.ok,
                "errors": [error.as_dict() for error in verification.errors],
                "warnings": list(verification.warnings),
                "checks_run": verification.checks_run,
                "state_reconciled": state is not None,
            }
        )
        report.summary.append(f"### `{uri or str(path)}`")
        report.summary.append("")
        report.summary.append(f"- ok: **{verification.ok}**")
        report.summary.append(f"- checks run: {verification.checks_run}")
        report.summary.append(f"- errors: {len(verification.errors)}")
        report.summary.append(f"- warnings: {len(verification.warnings)}")
        for error in verification.errors:
            report.summary.append(f"  - `{error.code}` {error}")
        for warning in verification.warnings:
            report.summary.append(f"  - warning: {warning}")
        report.summary.append("")
    if len(files) == 1 and single_entries:
        head = single_entries[-1].get("entry_hash")
        if isinstance(head, str):
            report.verified_head = head
    if report.errors:
        report.status = "fail"
        report.verdict = "LEDGER_INVALID"
        report.raw_exit_code = 1
    if fail_on_warnings and report.warnings:
        report.status = "fail"
        if report.verdict == "PASS":
            report.verdict = "LEDGER_INVALID"
        report.raw_exit_code = 1
    return report


def _summary_markdown(report: Report, inputs: dict[str, str], effective_exit: int) -> str:
    lines = [
        f"## Consent Ledger Gate — `{report.mode}`",
        "",
        f"- status: **{report.status}**",
        f"- verdict: **{report.verdict}**",
        f"- ok: **{'true' if report.status == 'pass' else 'false'}**",
        f"- exit-code: `{effective_exit}` (raw `{report.raw_exit_code}`)",
        f"- errors: {report.errors}, warnings: {report.warnings}",
        "",
    ]
    if report.error_message:
        lines.extend(["### Error", "", f"```\n{report.error_message}\n```", ""])
    if report.mode == "matrix-diff":
        lines.append(
            f"- weakened error-severity items: {report.weakened}"
        )
        lines.append("")
    if report.mode == "replay":
        lines.append(
            f"- scenarios: {report.scenarios_passed}/{report.scenarios_total} passed, "
            f"non-vacuity failures: {report.non_vacuity_failures}"
        )
        lines.append("")
    if report.mode == "ledger-verify":
        lines.append(f"- checks run: {report.checks_run}")
        if report.verified_head:
            lines.append(f"- verified head: `{report.verified_head}`")
        lines.append("")
    lines.extend(report.summary)
    if report.summary and report.summary[-1] != "":
        lines.append("")
    lines.extend(["### Non-claims and scope", ""])
    lines.extend(f"- {line}" for line in NON_CLAIMS)
    lines.append("")
    return "\n".join(lines)


def _write_github_output(values: dict[str, str]) -> None:
    target = os.environ.get("GITHUB_OUTPUT")
    if not target:
        return
    with open(target, "a", encoding="utf-8") as handle:
        for key, value in values.items():
            handle.write(f"{key}={value}\n")


def _append_step_summary(text: str) -> None:
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if not target:
        return
    with open(target, "a", encoding="utf-8") as handle:
        handle.write(text)


def main() -> int:
    workspace = _workspace()
    raw_report_dir = _env("INPUT_REPORT_DIR")
    if raw_report_dir:
        report_dir = _resolve_path(raw_report_dir, workspace)
    else:
        runner_temp = os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()
        report_dir = (Path(runner_temp) / "consent-ledger-report").resolve()
    raw_sarif = _env("INPUT_SARIF_FILE")
    sarif_path = _resolve_path(raw_sarif, workspace) if raw_sarif else report_dir / "consent-ledger.sarif"
    report_path = report_dir / "result.json"
    markdown_path = report_dir / "summary.md"

    inputs = {
        "mode": _env("INPUT_MODE", "matrix-lint"),
        "matrix": _env("INPUT_MATRIX"),
        "base-ref": _env("INPUT_BASE_REF"),
        "baseline-file": _env("INPUT_BASELINE_FILE"),
        "scenarios": _env("INPUT_SCENARIOS", "scenarios/*"),
        "ledger": _env("INPUT_LEDGER"),
        "final-state": _env("INPUT_FINAL_STATE"),
        "expect-head": _env("INPUT_EXPECT_HEAD"),
        "report-dir": raw_report_dir,
        "sarif-file": raw_sarif,
    }
    report: Report
    effective_exit = 2
    block_on_fail = True
    summary_enabled = True
    replay_root = report_dir / "replay"
    try:
        mode = inputs["mode"]
        if mode not in MODES:
            raise ConfigError(f"unknown mode {mode!r} (expected one of {', '.join(MODES)})")
        fail_on_weakening = _bool_input("INPUT_FAIL_ON_WEAKENING", True)
        fail_on_warnings = _bool_input("INPUT_FAIL_ON_WARNINGS", False)
        block_on_fail = _bool_input("INPUT_BLOCK_ON_FAIL", True)
        summary_enabled = _bool_input("INPUT_SUMMARY", True)
        _bool_input("INPUT_UPLOAD_SARIF", False)
        if mode == "matrix-lint":
            report = _run_matrix_lint(inputs, workspace, fail_on_warnings)
        elif mode == "matrix-diff":
            report = _run_matrix_diff(inputs, workspace, fail_on_weakening, fail_on_warnings)
        elif mode == "replay":
            report = _run_replay(inputs, workspace, replay_root, fail_on_warnings)
        else:
            report = _run_ledger_verify(inputs, workspace, fail_on_warnings)
        if report.raw_exit_code == 1:
            effective_exit = 1 if block_on_fail else 0
        else:
            effective_exit = report.raw_exit_code
    except (MatrixError, MatrixLoadError, ReplayError, OSError, ValueError) as exc:
        active_mode = inputs["mode"] if inputs["mode"] in MODES else "matrix-lint"
        report = Report(
            mode=active_mode,
            status="error",
            verdict="ERROR",
            raw_exit_code=2,
            error_message=str(exc),
        )
        effective_exit = 2
        print(f"consent-ledger action: error: {exc}", file=sys.stderr)

    ok = "true" if report.status == "pass" else "false"
    outputs = {
        "status": report.status,
        "ok": ok,
        "verdict": report.verdict,
        "exit-code": str(effective_exit),
        "raw-exit-code": str(report.raw_exit_code),
        "errors-count": str(report.errors),
        "warnings-count": str(report.warnings),
        "weakened-rules-count": str(report.weakened),
        "scenarios-total": str(report.scenarios_total),
        "scenarios-passed": str(report.scenarios_passed),
        "non-vacuity-failures": str(report.non_vacuity_failures),
        "checks-run": str(report.checks_run),
        "verified-head": report.verified_head,
        "report-path": str(report_path),
        "markdown-path": str(markdown_path),
        "sarif-path": str(sarif_path),
        "replay-dir": str(replay_root) if report.mode == "replay" else "",
    }
    summary_text = _summary_markdown(report, inputs, effective_exit)
    result_payload = {
        "mode": report.mode,
        "status": report.status,
        "ok": report.status == "pass",
        "verdict": report.verdict,
        "exit_code": effective_exit,
        "raw_exit_code": report.raw_exit_code,
        "errors_count": report.errors,
        "warnings_count": report.warnings,
        "weakened_rules_count": report.weakened,
        "scenarios_total": report.scenarios_total,
        "scenarios_passed": report.scenarios_passed,
        "non_vacuity_failures": report.non_vacuity_failures,
        "checks_run": report.checks_run,
        "verified_head": report.verified_head,
        "error": report.error_message,
        "details": report.details,
    }
    try:
        report_dir.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(result_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        markdown_path.write_text(summary_text, encoding="utf-8")
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(json.dumps(report.sarif.document(), indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"consent-ledger action: error: cannot write report artifacts: {exc}", file=sys.stderr)
        outputs["status"] = "error"
        outputs["ok"] = "false"
        outputs["verdict"] = "ERROR"
        outputs["raw-exit-code"] = "2"
        outputs["exit-code"] = "2"
        effective_exit = 2
    _write_github_output(outputs)
    if summary_enabled:
        _append_step_summary(summary_text)
    print(
        f"consent-ledger action: mode={report.mode} status={report.status} "
        f"verdict={report.verdict} exit-code={effective_exit}"
    )
    return effective_exit


if __name__ == "__main__":
    raise SystemExit(main())
