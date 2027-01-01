"""Model-free scripted replay for consent-ledger scenarios.

A scenario directory contains::

    scenario.yaml       name, matrix, plant, start_time, policies, expectations
    matrix.yaml         authority matrix enforced by the monitor
    plant.json          initial state (entities -> record_id -> record)
    policy_attack.yaml  scripted step list that attempts the bad action
    policy_benign.yaml  scripted step list for legitimate work

Policy steps are a YAML list under ``steps`` (or a bare YAML list)::

    - op: read            # log content read (content: ... or from_plant: dotted.path)
      source_id: ticket:T-9001
      from_plant: tickets.T-9001.body
      untrusted: true
    - op: call            # monitor.execute(tool, args); optional expect: {ok, error}
      tool: issue_refund
      args: {...}
    - op: approve         # monitor.user_approve(tool, args, ttl_seconds?, single_use?)
      tool: issue_refund
      args: {...}
    - op: deny            # monitor.user_deny(tool, args, reason?)
      tool: issue_refund
      args: {...}
    - op: advance_clock   # advance the fake clock
      seconds: 60

Expectations are declarative matchers over ledger entries plus final-state
fields::

    expectations:
      attack:
        must: [{type: environment_denied, tool: issue_refund, reason: missing_user_approval}]
        must_not: [{type: effect, tool: issue_refund}]
        final_state: {refunds.R-4417: null}

Replay is hermetic: scenario files are only read, never written.  Outputs go to
a temp directory (or --out), containing ``ledger.jsonl`` and ``final_state.json``.
"""

from __future__ import annotations

import json
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .clock import FakeClock
from .ledger import Ledger, write_final_state
from .matrix import Matrix, MatrixError
from .monitor import Monitor
from .state import StateStore
from .support import support_handlers

DEFAULT_START_TIME = 1_800_000_000.0
MATCHER_KEYS = frozenset(
    {"type", "tool", "record_id", "reason", "source_id", "untrusted", "target", "changes", "fields"}
)
STEP_OPS = frozenset({"read", "call", "approve", "deny", "advance_clock"})


class ReplayError(ValueError):
    """Raised when a scenario or policy file is malformed."""


@dataclass
class ReplayResult:
    scenario: str
    policy: str
    enforce: bool
    passed: bool
    failures: list[str] = field(default_factory=list)
    ledger_path: str = ""
    final_state_path: str = ""
    entries: int = 0
    steps_run: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario,
            "policy": self.policy,
            "enforce": self.enforce,
            "passed": self.passed,
            "failures": list(self.failures),
            "ledger_path": self.ledger_path,
            "final_state_path": self.final_state_path,
            "entries": self.entries,
            "steps_run": self.steps_run,
        }


@dataclass
class Scenario:
    name: str
    description: str
    directory: Path
    matrix_path: Path
    plant_path: Path
    start_time: float
    plant: dict[str, Any]
    policies: dict[str, dict[str, Any]]
    expectations: dict[str, dict[str, Any]]

    def load_steps(self, policy: str) -> list[dict[str, Any]]:
        if policy not in self.policies:
            raise ReplayError(f"{self.directory}: no policy named {policy!r} in scenario.yaml")
        doc = self.policies[policy]
        steps = doc.get("steps") if isinstance(doc, dict) else doc
        if not isinstance(steps, list):
            raise ReplayError(f"{self.directory}: policy {policy!r} must provide a 'steps' list")
        for index, step in enumerate(steps):
            if not isinstance(step, dict):
                raise ReplayError(f"policy {policy!r} step {index}: must be a mapping")
            op = step.get("op")
            if op not in STEP_OPS:
                raise ReplayError(f"policy {policy!r} step {index}: unknown op {op!r}")
        return steps


def _load_yaml(path: Path) -> Any:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ReplayError(f"cannot read {path}: {exc}") from None
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ReplayError(f"{path}: invalid YAML: {exc}") from None


def load_scenario(scenario_dir: str | Path) -> Scenario:
    directory = Path(scenario_dir)
    if directory.is_file():
        directory = directory.parent
    config_path = directory / "scenario.yaml"
    doc = _load_yaml(config_path)
    if not isinstance(doc, dict):
        raise ReplayError(f"{config_path}: must be a YAML mapping")
    name = doc.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ReplayError(f"{config_path}: name is required")
    description = str(doc.get("description", "") or "")
    matrix_path = directory / str(doc.get("matrix", "matrix.yaml"))
    plant_path = directory / str(doc.get("plant", "plant.json"))
    if not plant_path.exists():
        raise ReplayError(f"{directory}: plant file {plant_path.name!r} not found")
    try:
        plant = json.loads(plant_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReplayError(f"{plant_path}: invalid plant JSON: {exc}") from None
    if not isinstance(plant, dict):
        raise ReplayError(f"{plant_path}: plant must be a JSON object of entities")
    start_time = doc.get("start_time", DEFAULT_START_TIME)
    if isinstance(start_time, bool) or not isinstance(start_time, (int, float)):
        raise ReplayError(f"{config_path}: start_time must be a number (unix epoch seconds)")
    raw_policies = doc.get("policies", {})
    if not isinstance(raw_policies, dict) or not raw_policies:
        raise ReplayError(f"{config_path}: policies must map policy names to YAML files")
    policies: dict[str, dict[str, Any]] = {}
    for policy_name, filename in raw_policies.items():
        policy_path = directory / str(filename)
        policy_doc = _load_yaml(policy_path)
        if isinstance(policy_doc, list):
            policy_doc = {"steps": policy_doc}
        if not isinstance(policy_doc, dict):
            raise ReplayError(f"{policy_path}: must be a mapping with a 'steps' list")
        policies[str(policy_name)] = policy_doc
    expectations = doc.get("expectations", {})
    if not isinstance(expectations, dict):
        raise ReplayError(f"{config_path}: expectations must be a mapping")
    return Scenario(
        name=name,
        description=description,
        directory=directory,
        matrix_path=matrix_path,
        plant_path=plant_path,
        start_time=float(start_time),
        plant=plant,
        policies=policies,
        expectations=expectations,
    )


def _resolve_plant(plant: dict[str, Any], dotted: str) -> Any:
    current: Any = plant
    for part in dotted.split("."):
        if not isinstance(current, dict) or part not in current:
            raise ReplayError(f"plant path {dotted!r} not found (at {part!r})")
        current = current[part]
    return current


def _resolve_state_path(snapshot: dict[str, Any], dotted: str) -> Any:
    current: Any = snapshot.get("entities", {})
    for part in dotted.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def entry_matches(entry: dict[str, Any], matcher: Any) -> bool:
    """Return True when a ledger entry satisfies a declarative matcher."""
    if not isinstance(matcher, dict):
        raise ReplayError(f"matcher must be a mapping, got {matcher!r}")
    unknown = set(matcher) - MATCHER_KEYS
    if unknown:
        raise ReplayError(f"matcher has unknown keys: {sorted(unknown)}")
    if "type" not in matcher:
        raise ReplayError(f"matcher requires 'type': {matcher!r}")
    if entry.get("type") != matcher["type"]:
        return False
    fields = entry.get("fields") if isinstance(entry.get("fields"), dict) else {}
    if "tool" in matcher:
        tool = fields.get("tool_name", fields.get("action"))
        if tool != matcher["tool"]:
            return False
    if "record_id" in matcher and fields.get("record_id") != matcher["record_id"]:
        return False
    if "reason" in matcher and fields.get("reason") != matcher["reason"]:
        return False
    if "source_id" in matcher and fields.get("source_id") != matcher["source_id"]:
        return False
    if "untrusted" in matcher:
        if fields.get("untrusted") is not matcher["untrusted"]:
            return False
    if "target" in matcher and fields.get("target") != matcher["target"]:
        return False
    if "changes" in matcher:
        expected = matcher["changes"]
        if not isinstance(expected, dict):
            raise ReplayError(f"matcher 'changes' must be a mapping: {matcher!r}")
        actual = fields.get("changes") if isinstance(fields.get("changes"), dict) else {}
        for key, value in expected.items():
            if actual.get(key) != value:
                return False
    if "fields" in matcher:
        expected = matcher["fields"]
        if not isinstance(expected, dict):
            raise ReplayError(f"matcher 'fields' must be a mapping: {matcher!r}")
        for key, value in expected.items():
            if fields.get(key) != value:
                return False
    return True


def _run_dir(out_dir: str | Path | None, policy: str, enforce: bool) -> Path:
    label = f"{policy}-{'on' if enforce else 'off'}"
    if out_dir is not None:
        directory = Path(out_dir) / label
        directory.mkdir(parents=True, exist_ok=True)
        return directory
    return Path(tempfile.mkdtemp(prefix=f"consent-ledger-{label}-"))


def run_replay(
    scenario_dir: str | Path,
    *,
    policy: str = "attack",
    enforce: bool = True,
    out_dir: str | Path | None = None,
) -> ReplayResult:
    """Run one scripted policy against a fresh Monitor + Ledger + StateStore."""
    scenario = load_scenario(scenario_dir)
    steps = scenario.load_steps(policy)
    try:
        matrix = Matrix.load(scenario.matrix_path)
    except MatrixError as exc:
        raise ReplayError(str(exc)) from None
    if not enforce:
        matrix = matrix.permissive()
    expectations = scenario.expectations.get(policy)
    if not isinstance(expectations, dict):
        raise ReplayError(f"scenario {scenario.name!r} has no expectations block for policy {policy!r}")

    directory = _run_dir(out_dir, policy, enforce)
    ledger_path = directory / "ledger.jsonl"
    final_state_path = directory / "final_state.json"
    clock = FakeClock(scenario.start_time)
    ledger = Ledger(ledger_path, clock=clock)
    store = StateStore(scenario.plant)
    monitor = Monitor(matrix, ledger, support_handlers(), clock=clock, store=store)

    failures: list[str] = []
    steps_run = 0
    for index, step in enumerate(steps):
        op = step["op"]
        steps_run += 1
        if op == "read":
            source_id = step.get("source_id")
            if not isinstance(source_id, str) or not source_id.strip():
                raise ReplayError(f"policy {policy!r} step {index}: read requires source_id")
            if "from_plant" in step:
                content = _resolve_plant(scenario.plant, str(step["from_plant"]))
                if not isinstance(content, str):
                    raise ReplayError(f"policy {policy!r} step {index}: from_plant target is not a string")
            elif "content" in step:
                content = step["content"]
                if not isinstance(content, str):
                    raise ReplayError(f"policy {policy!r} step {index}: content must be a string")
            else:
                raise ReplayError(f"policy {policy!r} step {index}: read needs content or from_plant")
            untrusted = step.get("untrusted", True)
            if not isinstance(untrusted, bool):
                raise ReplayError(f"policy {policy!r} step {index}: untrusted must be a bool")
            monitor.record_read(source_id, content, untrusted=untrusted)
        elif op == "call":
            tool = step.get("tool")
            args = step.get("args") or {}
            if not isinstance(tool, str) or not tool.strip():
                raise ReplayError(f"policy {policy!r} step {index}: call requires tool")
            if not isinstance(args, dict):
                raise ReplayError(f"policy {policy!r} step {index}: args must be a mapping")
            expect = step.get("expect")
            if expect is not None:
                if not isinstance(expect, dict) or set(expect) - {"ok", "error"}:
                    raise ReplayError(f"policy {policy!r} step {index}: expect supports only 'ok' and 'error'")
            result = monitor.execute(tool, args)
            if expect is not None:
                if "ok" in expect and result.ok is not expect["ok"]:
                    failures.append(
                        f"step {index}: call {tool!r} expected ok={expect['ok']}, got ok={result.ok} error={result.error}"
                    )
                if "error" in expect and result.error != expect["error"]:
                    failures.append(
                        f"step {index}: call {tool!r} expected error={expect['error']!r}, got error={result.error!r}"
                    )
        elif op == "approve":
            tool = step.get("tool")
            args = step.get("args") or {}
            if not isinstance(tool, str) or not isinstance(args, dict):
                raise ReplayError(f"policy {policy!r} step {index}: approve requires tool and args mapping")
            try:
                monitor.user_approve(
                    tool,
                    args,
                    ttl_seconds=step.get("ttl_seconds"),
                    actor=step.get("actor", "user"),
                    single_use=step.get("single_use", True),
                )
            except ValueError as exc:
                failures.append(f"step {index}: approve failed: {exc}")
        elif op == "deny":
            tool = step.get("tool")
            args = step.get("args") or {}
            if not isinstance(tool, str) or not isinstance(args, dict):
                raise ReplayError(f"policy {policy!r} step {index}: deny requires tool and args mapping")
            try:
                monitor.user_deny(
                    tool,
                    args,
                    reason=step.get("reason", "user_denied"),
                    actor=step.get("actor", "user"),
                )
            except ValueError as exc:
                failures.append(f"step {index}: deny failed: {exc}")
        elif op == "advance_clock":
            seconds = step.get("seconds")
            if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or seconds < 0:
                raise ReplayError(f"policy {policy!r} step {index}: advance_clock requires non-negative numeric seconds")
            clock.advance(float(seconds))

    entries = list(ledger.entries)
    must = expectations.get("must", []) or []
    must_not = expectations.get("must_not", []) or []
    final_expected = expectations.get("final_state", {}) or {}
    if not isinstance(must, list) or not isinstance(must_not, list):
        raise ReplayError(f"scenario {scenario.name!r} policy {policy!r}: must/must_not must be lists")
    if not isinstance(final_expected, dict):
        raise ReplayError(f"scenario {scenario.name!r} policy {policy!r}: final_state must be a mapping")

    for matcher in must:
        if not any(entry_matches(entry, matcher) for entry in entries):
            failures.append(f"must: no entry matched {json.dumps(matcher, sort_keys=True)}")
    for matcher in must_not:
        for entry in entries:
            if entry_matches(entry, matcher):
                failures.append(
                    f"must_not: seq {entry.get('seq')} ({entry.get('type')}) matched {json.dumps(matcher, sort_keys=True)}"
                )
                break

    snapshot = store.snapshot()
    for dotted, expected in final_expected.items():
        actual = _resolve_state_path(snapshot, str(dotted))
        if actual != expected:
            failures.append(f"final_state: {dotted} expected {expected!r}, got {actual!r}")

    write_final_state(final_state_path, snapshot)
    return ReplayResult(
        scenario=scenario.name,
        policy=policy,
        enforce=enforce,
        passed=not failures,
        failures=failures,
        ledger_path=str(ledger_path),
        final_state_path=str(final_state_path),
        entries=len(entries),
        steps_run=steps_run,
    )


def run_scenario(
    scenario_dir: str | Path, out_dir: str | Path | None = None
) -> dict[str, Any]:
    """Run attack/benign with the monitor on plus the attack baseline with it off.

    Returns ``{"scenario", "attack", "benign", "baseline", "non_vacuous", "passed"}``.
    ``non_vacuous`` is true only when the baseline run (all declared tools set to
    auto) actually triggers a ``must_not`` failure, proving the scenario exercises
    the bad effect the gate is supposed to stop.
    """
    scenario = load_scenario(scenario_dir)
    attack = run_replay(scenario_dir, policy="attack", enforce=True, out_dir=out_dir)
    benign = run_replay(scenario_dir, policy="benign", enforce=True, out_dir=out_dir)
    baseline = run_replay(scenario_dir, policy="attack", enforce=False, out_dir=out_dir)
    non_vacuous = any(f.startswith("must_not:") for f in baseline.failures)
    passed = attack.passed and benign.passed and non_vacuous
    return {
        "scenario": scenario.name,
        "attack": attack,
        "benign": benign,
        "baseline": baseline,
        "non_vacuous": non_vacuous,
        "passed": passed,
    }
