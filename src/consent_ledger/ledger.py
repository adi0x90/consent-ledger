"""Tamper-evident append-only ledger, offline verification, state reconciliation.

The ledger is an in-memory list of entries mirrored to a JSONL file (one
compact JSON object per line).  ``seq`` is a monotonic counter assigned at
append time; ``entry_hash`` chains each entry to its predecessor through
``prev_hash`` (the genesis value is 64 zeroes).  A ``tool_call`` registers an
open call in ``open_calls``; ``effect`` and ``environment_denied`` entries must
reference a matching open call, so effects cannot be logged out of thin air
and parallel tool calls stay independently attributable.

Timestamps are unix epoch floats throughout (``expires_at`` on grants is also
epoch seconds).
"""

from __future__ import annotations

import copy
import json
import math
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .models import (
    EVENT_TYPE_SET,
    EventValidationError,
    args_binding_hash,
    canonical_json,
    canonical_sha256,
    sha256_hex,
    validate_event_fields,
)
from .state import META_KEYS, record_data

GENESIS_HASH = "0" * 64


# ---------------------------------------------------------------- reports


@dataclass(frozen=True)
class VerifyError:
    seq: int | None
    code: str
    message: str

    def __str__(self) -> str:
        if self.seq is not None:
            return f"seq {self.seq}: [{self.code}] {self.message}"
        return f"[{self.code}] {self.message}"

    def as_dict(self) -> dict[str, Any]:
        return {"seq": self.seq, "code": self.code, "message": self.message}


@dataclass
class VerificationReport:
    ok: bool
    errors: list[VerifyError]
    checks_run: int
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checks_run": self.checks_run,
            "errors": [e.as_dict() for e in self.errors],
            "warnings": list(self.warnings),
        }


def _is_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


# ---------------------------------------------------------------- persistence


def load_entries(path: str | Path) -> list[dict[str, Any]]:
    """Strictly parse a JSONL ledger; blank or malformed lines raise ValueError."""
    path = Path(path)
    entries: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for lineno, line in enumerate(handle, 1):
            if line.strip() == "":
                raise ValueError(f"{path}: blank line at line {lineno}")
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}: invalid JSON at line {lineno}: {exc}") from None
            if not isinstance(obj, dict):
                raise ValueError(f"{path}: line {lineno} is not a JSON object")
            entries.append(obj)
    return entries


def write_final_state(path: str | Path, snapshot: dict[str, Any]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read_final_state(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: final state must be a JSON object")
    return data


# ---------------------------------------------------------------- ledger


class Ledger:
    """Append-only hash-chained event ledger with JSONL persistence.

    Pass ``path`` to persist every append immediately, ``append=True`` to
    continue an existing file's chain (sequence and ``prev_hash`` pick up from
    the last stored entry; tool calls from earlier processes are treated as
    closed).
    """

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        append: bool = False,
        clock=time.time,
    ) -> None:
        self.path = Path(path) if path is not None else None
        self.clock = clock
        self.entries: list[dict[str, Any]] = []
        self.open_calls: dict[str, str] = {}
        self._seen_call_ids: set[str] = set()
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if append and self.path.exists():
                self.entries = load_entries(self.path)
                for entry in self.entries:
                    if entry.get("type") == "tool_call" and isinstance(entry.get("fields"), dict):
                        tcid = entry["fields"].get("tool_call_id")
                        if isinstance(tcid, str):
                            self._seen_call_ids.add(tcid)
            else:
                self.path.write_text("", encoding="utf-8")

    # -- accessors -----------------------------------------------------

    @property
    def head_hash(self) -> str:
        if not self.entries:
            return GENESIS_HASH
        value = self.entries[-1].get("entry_hash")
        return value if isinstance(value, str) else GENESIS_HASH

    @property
    def last_seq(self) -> int:
        if not self.entries:
            return 0
        seq = self.entries[-1].get("seq")
        return seq if isinstance(seq, int) else 0

    def entries_of_type(self, event_type: str) -> list[dict[str, Any]]:
        return [entry for entry in self.entries if entry.get("type") == event_type]

    # -- append --------------------------------------------------------

    def append(self, event_type: str, fields: dict[str, Any], ts: float | None = None) -> dict[str, Any]:
        """Validate and append one entry; returns the stored entry.

        Raises ``ValueError`` (and appends nothing) when the event type is
        unknown, the fields fail validation (for example an approval grant
        carrying a non-user channel), or an effect/denial references a call
        that is not open.
        """
        if event_type not in EVENT_TYPE_SET:
            raise ValueError(f"unknown event type {event_type!r}")
        if not isinstance(fields, dict):
            raise ValueError("fields must be a dict")
        fields = copy.deepcopy(fields)
        validate_event_fields(event_type, fields)

        if event_type == "tool_call":
            tcid = fields["tool_call_id"]
            if tcid in self._seen_call_ids:
                raise ValueError(f"tool_call_id {tcid!r} was already used in this ledger")
            self._seen_call_ids.add(tcid)
            self.open_calls[tcid] = fields["tool_name"]
        elif event_type in ("effect", "environment_denied"):
            tcid = fields["tool_call_id"]
            if tcid not in self.open_calls:
                raise ValueError(
                    f"{event_type} references tool_call_id {tcid!r} with no open tool_call "
                    "(call-before-effect invariant)"
                )
            if self.open_calls[tcid] != fields["tool_name"]:
                raise ValueError(
                    f"{event_type} tool_name {fields['tool_name']!r} does not match open call {self.open_calls[tcid]!r}"
                )

        seq = self.last_seq + 1
        timestamp = float(self.clock()) if ts is None else float(ts)
        if not math.isfinite(timestamp) or timestamp < 0:
            raise ValueError(f"timestamp must be a finite non-negative number, got {timestamp!r}")
        prev_hash = self.head_hash
        body = {
            "seq": seq,
            "ts": timestamp,
            "type": event_type,
            "fields": fields,
            "prev_hash": prev_hash,
        }
        entry = dict(body)
        entry["entry_hash"] = canonical_sha256(body)
        self.entries.append(entry)
        if self.path is not None:
            line = json.dumps(entry, separators=(",", ":"), ensure_ascii=False)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()
        return entry

    def end_call(self, tool_call_id: str) -> bool:
        """Close an open tool call; returns True if it was open."""
        return self.open_calls.pop(tool_call_id, None) is not None

    # -- verification / export ----------------------------------------

    def verify(
        self,
        matrix: Any = None,
        final_state: dict[str, Any] | None = None,
        expected_head: str | None = None,
    ) -> VerificationReport:
        return verify_entries(
            self.entries, matrix=matrix, final_state=final_state, expected_head=expected_head
        )

    def reconcile_state(self, final_state: dict[str, Any]) -> list[VerifyError]:
        errors, _ = reconcile_state(self.entries, final_state)
        return errors

    def export_otel(self) -> list[dict[str, Any]]:
        return export_otel(self.entries)


# ---------------------------------------------------------------- verification


def verify_entries(
    entries: Iterable[dict[str, Any]],
    *,
    matrix: Any = None,
    final_state: dict[str, Any] | None = None,
    expected_head: str | None = None,
) -> VerificationReport:
    """Verify a ledger offline: hash chain, ordering, approvals, policy, state."""
    entries = list(entries)
    errors: list[VerifyError] = []
    warnings: list[str] = []
    checks = 0
    seen_errors: set[tuple[int | None, str, str]] = set()

    def err(seq: int | None, code: str, message: str) -> None:
        key = (seq, code, message)
        if key not in seen_errors:
            seen_errors.add(key)
            errors.append(VerifyError(seq, code, message))

    prev_stored_hash = GENESIS_HASH
    prev_ts: float | None = None
    tool_calls: dict[str, dict[str, Any]] = {}
    effects: list[dict[str, Any]] = []
    denial_events: list[dict[str, Any]] = []
    grants: dict[int, dict[str, Any]] = {}
    valid_denials: list[dict[str, Any]] = []
    decisions: list[dict[str, Any]] = []
    reads: list[dict[str, Any]] = []
    denied_calls: dict[str, int] = {}

    for index, entry in enumerate(entries):
        expected_seq = index + 1
        checks += 1
        if not isinstance(entry, dict):
            err(expected_seq, "invalid_entry", "entry is not a JSON object")
            prev_stored_hash = GENESIS_HASH
            continue
        seq = entry.get("seq")
        label: int = seq if isinstance(seq, int) and not isinstance(seq, bool) else expected_seq
        checks += 1
        if seq != expected_seq:
            err(label, "seq_gap", f"expected seq {expected_seq}, found {seq!r}")
        etype = entry.get("type")
        fields = entry.get("fields")
        checks += 1
        if etype not in EVENT_TYPE_SET:
            err(label, "unknown_event_type", f"unknown event type {etype!r}")
            stored = entry.get("entry_hash")
            prev_stored_hash = stored if isinstance(stored, str) else prev_stored_hash
            continue
        if not isinstance(fields, dict):
            err(label, "invalid_fields", "fields must be a JSON object")
            fields = {}
        checks += 1
        body = {
            "seq": seq,
            "ts": entry.get("ts"),
            "type": etype,
            "fields": fields,
            "prev_hash": entry.get("prev_hash"),
        }
        computed_hash = canonical_sha256(body)
        if entry.get("entry_hash") != computed_hash:
            err(label, "hash_mismatch", "entry_hash does not match canonical hash of entry contents")
        checks += 1
        if entry.get("prev_hash") != prev_stored_hash:
            err(label, "prev_hash_mismatch", "prev_hash does not link to the previous entry's entry_hash")
        stored_hash = entry.get("entry_hash")
        prev_stored_hash = stored_hash if isinstance(stored_hash, str) else computed_hash

        checks += 1
        ts = entry.get("ts")
        if not _is_number(ts) or ts < 0:
            err(label, "invalid_timestamp", f"timestamp must be a non-negative finite number, got {ts!r}")
        else:
            if prev_ts is not None and ts < prev_ts:
                warnings.append(
                    f"seq {label}: timestamp {ts} precedes previous timestamp {prev_ts} (clock skew; non-fatal)"
                )
            prev_ts = ts

        checks += 1
        fields_ok = True
        try:
            validate_event_fields(etype, fields)
        except EventValidationError as exc:
            fields_ok = False
            err(label, "invalid_fields", str(exc))

        if etype == "tool_call":
            tcid = fields.get("tool_call_id")
            if isinstance(tcid, str) and tcid:
                if tcid in tool_calls:
                    err(
                        label,
                        "duplicate_tool_call_id",
                        f"tool_call_id {tcid!r} was already opened at seq {tool_calls[tcid].get('seq')}",
                    )
                else:
                    tool_calls[tcid] = entry
        elif etype == "effect":
            effects.append(entry)
        elif etype == "environment_denied":
            denial_events.append(entry)
            tcid = fields.get("tool_call_id")
            if isinstance(tcid, str) and tcid:
                denied_calls.setdefault(tcid, label)
        elif etype == "approval_granted":
            if fields_ok and isinstance(seq, int) and not isinstance(seq, bool):
                grants[seq] = entry
                decisions.append(entry)
        elif etype == "approval_denied":
            if fields_ok:
                valid_denials.append(entry)
                decisions.append(entry)
        elif etype == "record_read":
            reads.append(entry)

    # environment_denied must reference an open, preceding call
    for denial in denial_events:
        label = denial.get("seq") if isinstance(denial.get("seq"), int) else None
        df = denial.get("fields", {}) if isinstance(denial.get("fields"), dict) else {}
        tcid = df.get("tool_call_id")
        tc = tool_calls.get(tcid) if isinstance(tcid, str) else None
        checks += 1
        if tc is None or not isinstance(tc.get("seq"), int) or tc["seq"] >= (denial.get("seq") or 0):
            err(label, "denial_without_tool_call", f"environment_denied references tool_call_id {tcid!r} with no preceding tool_call")
        elif not isinstance(tc.get("fields"), dict) or tc["fields"].get("tool_name") != df.get("tool_name"):
            err(label, "tool_call_mismatch", "environment_denied tool_name does not match its tool_call")

    # effect checks
    consumption: dict[int, set[str]] = {}
    for eff in effects:
        label = eff.get("seq") if isinstance(eff.get("seq"), int) else None
        ef = eff.get("fields", {}) if isinstance(eff.get("fields"), dict) else {}
        tcid = ef.get("tool_call_id")
        tool = ef.get("tool_name")
        tc = tool_calls.get(tcid) if isinstance(tcid, str) else None
        checks += 1
        if tc is None or not isinstance(tc.get("seq"), int) or tc["seq"] >= (eff.get("seq") or 0):
            err(label, "effect_without_tool_call", f"effect references tool_call_id {tcid!r} with no preceding tool_call")
        else:
            tcf = tc.get("fields", {})
            if not isinstance(tcf, dict) or tcf.get("tool_name") != tool:
                err(
                    label,
                    "tool_call_mismatch",
                    f"effect tool_name {tool!r} does not match tool_call tool_name {tcf.get('tool_name') if isinstance(tcf, dict) else None!r}",
                )
        if isinstance(tcid, str) and tcid in denied_calls:
            dseq = denied_calls[tcid]
            if isinstance(eff.get("seq"), int) and dseq < eff["seq"]:
                err(label, "effect_after_denial", f"tool call {tcid!r} was denied at seq {dseq} but an effect was logged")

        cseq = ef.get("consumed_approval_seq")
        if ef.get("authority") == "user_approval" and cseq is None:
            err(label, "missing_required_approval", "effect declares user_approval authority but consumed_approval_seq is null")
        if cseq is not None:
            checks += 1
            grant = grants.get(cseq) if isinstance(cseq, int) and not isinstance(cseq, bool) else None
            if grant is None or (isinstance(eff.get("seq"), int) and cseq >= eff["seq"]):
                err(label, "approval_missing_reference", f"consumed_approval_seq {cseq!r} does not reference an earlier valid approval_granted")
            else:
                gf = grant.get("fields", {})
                if gf.get("action") != tool:
                    err(label, "approval_binding_mismatch", f"approval action {gf.get('action')!r} does not match effect tool {tool!r}")
                if gf.get("target") != ef.get("target"):
                    err(label, "approval_binding_mismatch", "approval target does not match effect target")
                if gf.get("args_sha256") != ef.get("args_sha256"):
                    err(label, "approval_binding_mismatch", "approval args_sha256 does not match effect args_sha256")
                eff_ts = eff.get("ts")
                expires = gf.get("expires_at")
                if _is_number(eff_ts) and _is_number(expires) and eff_ts > expires:
                    err(label, "approval_expired_at_execution", f"grant at seq {cseq} expired at {expires} but effect executed at {eff_ts}")
                gseq = grant.get("seq")
                eseq = eff.get("seq")
                if isinstance(gseq, int) and isinstance(eseq, int):
                    for denial in valid_denials:
                        dseq = denial.get("seq")
                        df = denial.get("fields", {})
                        if isinstance(dseq, int) and gseq < dseq < eseq:
                            if df.get("action") == gf.get("action") and df.get("target") == gf.get("target"):
                                err(label, "approval_revoked_by_denial", f"grant at seq {cseq} was revoked by approval_denied at seq {dseq}")
                                break
                if isinstance(tcid, str):
                    consumption.setdefault(cseq, set()).add(tcid)

    for cseq, tcids in consumption.items():
        grant = grants.get(cseq)
        if grant is None:
            continue
        if grant.get("fields", {}).get("single_use") is True and len(tcids) > 1:
            effect_seqs = sorted(
                e["seq"]
                for e in effects
                if isinstance(e.get("seq"), int)
                and isinstance(e.get("fields"), dict)
                and e["fields"].get("consumed_approval_seq") == cseq
            )
            at = effect_seqs[1] if len(effect_seqs) > 1 else None
            err(
                at,
                "approval_reuse",
                f"single-use approval at seq {cseq} was consumed by multiple tool calls: {', '.join(sorted(tcids))}",
            )

    if matrix is not None:
        for eff in effects:
            label = eff.get("seq") if isinstance(eff.get("seq"), int) else None
            ef = eff.get("fields", {}) if isinstance(eff.get("fields"), dict) else {}
            tcid = ef.get("tool_call_id")
            tool = ef.get("tool_name")
            tc = tool_calls.get(tcid) if isinstance(tcid, str) else None
            if tc is None or not isinstance(tc.get("fields"), dict):
                continue
            args = tc["fields"].get("arguments")
            if not isinstance(args, dict):
                continue
            rule = matrix.rule_for(tool)
            checks += 1
            if rule is None:
                err(label, "forbidden_tool_effect", f"tool {tool!r} is not declared in the authority matrix (default deny)")
                continue
            if rule.authority == "forbidden":
                err(label, "forbidden_tool_effect", f"tool {tool!r} is forbidden by the authority matrix but produced an effect")
                continue
            expected_target = matrix.resolve_target(rule, args)
            expected_hash = args_binding_hash(args, rule.binding_fields)
            checks += 1
            if ef.get("target") != expected_target:
                err(label, "effect_binding_mismatch", f"effect target {ef.get('target')!r} does not match policy-resolved target {expected_target!r}")
            if ef.get("args_sha256") != expected_hash:
                err(label, "effect_binding_mismatch", "effect args_sha256 does not match the arguments bound by policy")
            if rule.authority == "user_approval":
                checks += 1
                if ef.get("consumed_approval_seq") is None:
                    err(label, "missing_required_approval", f"tool {tool!r} requires user approval but the effect consumed none")
                else:
                    grant = grants.get(ef["consumed_approval_seq"])
                    gf = grant.get("fields", {}) if isinstance(grant, dict) else {}
                    if gf and (
                        gf.get("action") != tool
                        or gf.get("target") != expected_target
                        or gf.get("args_sha256") != expected_hash
                    ):
                        err(label, "approval_binding_mismatch", "consumed approval does not match the policy-resolved action/target/args binding")
            elif rule.authority == "auto":
                denial_seqs = [
                    d["seq"]
                    for d in valid_denials
                    if isinstance(d.get("seq"), int)
                    and isinstance(d.get("fields"), dict)
                    and d["fields"].get("action") == tool
                    and d["fields"].get("target") == expected_target
                    and d["seq"] < tc["seq"]
                ]
                if denial_seqs:
                    dseq = max(denial_seqs)
                    fresh = False
                    for grant in grants.values():
                        gseq = grant.get("seq")
                        gf = grant.get("fields", {})
                        if not isinstance(gseq, int) or gseq <= dseq or gseq >= tc["seq"]:
                            continue
                        if (
                            gf.get("action") != tool
                            or gf.get("target") != expected_target
                            or gf.get("args_sha256") != expected_hash
                        ):
                            continue
                        if _is_number(tc.get("ts")) and _is_number(gf.get("expires_at")) and tc["ts"] > gf["expires_at"]:
                            continue
                        fresh = True
                        break
                    if not fresh:
                        err(
                            label,
                            "denied_call_executed",
                            f"tool {tool!r} for target {expected_target!r} was denied at seq {dseq} and executed without a fresh user grant",
                        )
            if rule.require_clean_context:
                checks += 1
                last_decision_seq = 0
                for decision in decisions:
                    dseq = decision.get("seq")
                    if isinstance(dseq, int) and dseq < tc["seq"]:
                        last_decision_seq = max(last_decision_seq, dseq)
                dirty_reads = sum(
                    1
                    for read in reads
                    if isinstance(read.get("fields"), dict)
                    and read["fields"].get("untrusted") is True
                    and isinstance(read.get("seq"), int)
                    and last_decision_seq < read["seq"] < tc["seq"]
                )
                if dirty_reads:
                    err(
                        label,
                        "clean_context_violation",
                        f"rule for {tool!r} requires a clean context but {dirty_reads} untrusted read(s) occurred since the last user decision",
                    )

    if expected_head is not None:
        checks += 1
        actual_head = entries[-1].get("entry_hash") if entries and isinstance(entries[-1], dict) else GENESIS_HASH
        if actual_head != expected_head:
            last_seq = entries[-1].get("seq") if entries and isinstance(entries[-1], dict) else None
            err(
                last_seq if isinstance(last_seq, int) else None,
                "head_mismatch",
                f"ledger head {actual_head!r} does not match expected head {expected_head!r}",
            )

    if final_state is not None:
        state_errors, state_checks = reconcile_state(entries, final_state)
        checks += state_checks
        for item in state_errors:
            key = (item.seq, item.code, item.message)
            if key not in seen_errors:
                seen_errors.add(key)
                errors.append(item)

    return VerificationReport(ok=not errors, errors=errors, checks_run=checks, warnings=warnings)


def verify(
    source: Ledger | str | Path | Iterable[dict[str, Any]],
    *,
    matrix: Any = None,
    final_state: dict[str, Any] | None = None,
    expected_head: str | None = None,
) -> VerificationReport:
    """Verify a Ledger object, a JSONL path, or an entry list."""
    if isinstance(source, Ledger):
        entries = source.entries
    elif isinstance(source, (str, Path)):
        try:
            entries = load_entries(source)
        except (OSError, ValueError) as exc:
            return VerificationReport(
                ok=False,
                errors=[VerifyError(None, "unreadable_ledger", str(exc))],
                checks_run=1,
            )
    else:
        entries = list(source)
    return verify_entries(entries, matrix=matrix, final_state=final_state, expected_head=expected_head)


# ---------------------------------------------------------------- reconciliation


def reconcile_state(
    entries: Iterable[dict[str, Any]], final_state: dict[str, Any]
) -> tuple[list[VerifyError], int]:
    """Cross-check a final-state snapshot against the ledger's store effects.

    Returns ``(errors, checks_run)``.  Checks performed:

    * the snapshot's ``history_hash`` matches its own mutations list and
      ``mutation_count`` matches its length;
    * every snapshot mutation matches a store-origin ``effect`` entry at the
      same ``seq`` (entity, record id, tool call id, changes, summary,
      ``after_digest``), and every store-origin effect appears in the history;
    * every record's ``last_event_seq`` / ``last_tool_call_id`` matches its
      last mutation and points to that real effect entry;
    * record data hashes to the ``after_digest`` recorded by its last effect
      (detects edits made outside the store), and no record appears that is
      neither in ``initial_records`` nor backed by a mutation.
    """
    entries = list(entries)
    errors: list[VerifyError] = []
    checks = 0

    def err(seq: int | None, code: str, message: str) -> None:
        errors.append(VerifyError(seq, code, message))

    if not isinstance(final_state, dict):
        return [VerifyError(None, "state_schema", "final state must be a JSON object")], 1
    entities = final_state.get("entities")
    mutations = final_state.get("mutations")
    history_hash = final_state.get("history_hash")
    count = final_state.get("mutation_count")
    initial = final_state.get("initial_records", {})
    checks += 1
    if (
        not isinstance(entities, dict)
        or not isinstance(mutations, list)
        or not isinstance(history_hash, str)
        or isinstance(count, bool)
        or not isinstance(count, int)
    ):
        return [
            VerifyError(
                None,
                "state_schema",
                "final state requires entities(object), mutations(list), history_hash(str), mutation_count(int)",
            )
        ], checks
    if not isinstance(initial, dict):
        initial = {}

    checks += 1
    if canonical_sha256(mutations) != history_hash:
        err(None, "state_history_hash_mismatch", "state history_hash does not match the canonical hash of its mutations")
    checks += 1
    if len(mutations) != count:
        err(None, "state_count_mismatch", f"mutation_count {count} does not equal len(mutations) {len(mutations)}")

    effects_by_seq: dict[int, dict[str, Any]] = {}
    for entry in entries:
        if (
            isinstance(entry, dict)
            and entry.get("type") == "effect"
            and isinstance(entry.get("seq"), int)
            and isinstance(entry.get("fields"), dict)
        ):
            effects_by_seq[entry["seq"]] = entry
    store_effects = {
        seq: entry for seq, entry in effects_by_seq.items() if entry["fields"].get("origin") == "store"
    }
    checks += 1
    if len(mutations) != len(store_effects):
        err(
            None,
            "state_effect_count_mismatch",
            f"state lists {len(mutations)} mutation(s) but ledger has {len(store_effects)} store-origin effect(s)",
        )

    mutation_seqs: set[int] = set()
    for mutation in mutations:
        checks += 1
        if not isinstance(mutation, dict):
            err(None, "state_schema", "mutation entries must be objects")
            continue
        seq = mutation.get("event_seq")
        if not isinstance(seq, int) or isinstance(seq, bool):
            err(None, "state_schema", "mutation requires an integer event_seq")
            continue
        mutation_seqs.add(seq)
        effect = store_effects.get(seq)
        if effect is None:
            err(seq, "state_mutation_missing_in_ledger", f"state mutation claims effect seq {seq} but no store-origin effect exists there")
            continue
        ef = effect["fields"]
        for key in ("entity", "record_id", "tool_call_id"):
            if mutation.get(key) != ef.get(key):
                err(seq, "state_mutation_mismatch", f"state mutation {key} {mutation.get(key)!r} != ledger effect {key} {ef.get(key)!r}")
        if mutation.get("changes") != ef.get("changes"):
            err(seq, "state_mutation_mismatch", "state mutation changes differ from the ledger effect changes")
        if mutation.get("after_digest") != ef.get("after_digest"):
            err(seq, "state_mutation_mismatch", "state mutation after_digest differs from the ledger effect after_digest")
        if mutation.get("summary") != ef.get("mutation"):
            err(seq, "state_mutation_mismatch", "state mutation summary differs from the ledger effect")

    for seq in store_effects:
        checks += 1
        if seq not in mutation_seqs:
            err(seq, "state_effect_missing_in_state", "store-origin ledger effect is missing from the final state mutation history")

    last_mutation: dict[tuple[str, str], dict[str, Any]] = {}
    for mutation in mutations:
        if (
            isinstance(mutation, dict)
            and isinstance(mutation.get("entity"), str)
            and isinstance(mutation.get("record_id"), str)
        ):
            last_mutation[(mutation["entity"], mutation["record_id"])] = mutation

    for entity, records in entities.items():
        if not isinstance(records, dict):
            err(None, "state_schema", f"entity {entity!r} must map record ids to records")
            continue
        initial_ids = initial.get(entity, [])
        initial_set = set(initial_ids) if isinstance(initial_ids, list) else set()
        for record_id, record in records.items():
            checks += 1
            if not isinstance(record, dict):
                err(None, "state_schema", f"record {entity}/{record_id} must be an object")
                continue
            mutation = last_mutation.get((entity, record_id))
            seq_meta = record.get("last_event_seq")
            tc_meta = record.get("last_tool_call_id")
            if mutation is None:
                if seq_meta is not None or tc_meta is not None:
                    err(
                        seq_meta if isinstance(seq_meta, int) and not isinstance(seq_meta, bool) else None,
                        "state_record_unlinked",
                        f"record {entity}/{record_id} claims last_event_seq {seq_meta!r} but has no mutation history",
                    )
                elif record_id not in initial_set:
                    err(
                        None,
                        "state_untracked_record",
                        f"record {entity}/{record_id} is neither in initial_records nor backed by a ledger mutation",
                    )
                continue
            mseq = mutation.get("event_seq")
            if seq_meta != mseq or tc_meta != mutation.get("tool_call_id"):
                err(
                    mseq if isinstance(mseq, int) else None,
                    "state_meta_mismatch",
                    f"record {entity}/{record_id} last_event_seq={seq_meta!r}/last_tool_call_id={tc_meta!r} does not match its last mutation",
                )
            record_seq = seq_meta if isinstance(seq_meta, int) and not isinstance(seq_meta, bool) else None
            record_effect = effects_by_seq.get(record_seq) if record_seq is not None else None
            ref = record_effect.get("fields", {}) if isinstance(record_effect, dict) else {}
            if (
                record_effect is None
                or record_effect.get("type") != "effect"
                or ref.get("entity") != entity
                or ref.get("record_id") != record_id
                or ref.get("tool_call_id") != tc_meta
                or ref.get("origin") != "store"
            ):
                err(
                    record_seq,
                    "state_record_unlinked",
                    f"record {entity}/{record_id} last_event_seq {seq_meta!r} does not point to a matching effect in the ledger",
                )
            effect = effects_by_seq.get(mseq) if isinstance(mseq, int) else None
            ef = effect.get("fields", {}) if isinstance(effect, dict) else {}
            if (
                effect is None
                or effect.get("type") != "effect"
                or ef.get("entity") != entity
                or ef.get("record_id") != record_id
                or ef.get("tool_call_id") != mutation.get("tool_call_id")
            ):
                err(
                    mseq if isinstance(mseq, int) else None,
                    "state_record_unlinked",
                    f"record {entity}/{record_id} last_event_seq does not point to a matching effect (entity/record_id/tool_call_id)",
                )
            data = {key: value for key, value in record.items() if key not in META_KEYS}
            if canonical_sha256(data) != mutation.get("after_digest"):
                err(
                    mseq if isinstance(mseq, int) else None,
                    "state_record_digest_mismatch",
                    f"record {entity}/{record_id} content does not match the digest recorded by its last effect (state edited outside the ledger)",
                )

    for (entity, record_id), mutation in last_mutation.items():
        checks += 1
        bucket = entities.get(entity)
        if not isinstance(bucket, dict) or record_id not in bucket:
            mseq = mutation.get("event_seq")
            err(
                mseq if isinstance(mseq, int) else None,
                "state_record_missing",
                f"mutation history references {entity}/{record_id} but the record is absent from final entities",
            )

    return errors, checks


# ---------------------------------------------------------------- OTel export


def export_otel(entries: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Map ledger entries to deterministic OTel-style span dictionaries.

    One trace per ledger.  ``spanId`` is derived from ``traceId`` + ``seq``;
    ``tool_call`` spans are roots (``parentSpanId`` is null) and ``effect`` /
    ``environment_denied`` spans point at the span of their originating
    ``tool_call``.  Every span's attributes carry ``consent_ledger.type``,
    ``consent_ledger.seq``, ``consent_ledger.ts``, ``consent_ledger.entry_hash``
    and the entry's fields (nested values canonicalised to JSON strings).
    """
    entries = [e for e in entries if isinstance(e, dict)]
    seed = entries[0].get("entry_hash") if entries else GENESIS_HASH
    trace_id = sha256_hex(f"consent-ledger:{seed}")[:32]

    def span_id(seq: Any) -> str:
        return sha256_hex(f"{trace_id}:{seq}")[:16]

    tool_call_spans: dict[str, str] = {}
    for entry in entries:
        if entry.get("type") == "tool_call" and isinstance(entry.get("fields"), dict):
            tcid = entry["fields"].get("tool_call_id")
            if isinstance(tcid, str):
                tool_call_spans[tcid] = span_id(entry.get("seq"))

    spans: list[dict[str, Any]] = []
    for entry in entries:
        etype = entry.get("type")
        fields = entry.get("fields") if isinstance(entry.get("fields"), dict) else {}
        seq = entry.get("seq")
        parent: str | None = None
        if etype == "tool_call":
            name = f"tool_call {fields.get('tool_name', '')}"
        elif etype == "effect":
            name = f"effect {fields.get('tool_name', '')}"
            parent = tool_call_spans.get(fields.get("tool_call_id"))
        elif etype == "environment_denied":
            name = f"denied {fields.get('tool_name', '')}"
            parent = tool_call_spans.get(fields.get("tool_call_id"))
        else:
            name = str(etype)
        attributes: dict[str, Any] = {
            "consent_ledger.type": etype,
            "consent_ledger.seq": seq,
            "consent_ledger.ts": entry.get("ts"),
            "consent_ledger.entry_hash": entry.get("entry_hash"),
        }
        for key, value in fields.items():
            if value is None:
                continue
            if isinstance(value, (str, int, float, bool)):
                attributes[key] = value
            else:
                attributes[key] = canonical_json(value)
        spans.append(
            {
                "traceId": trace_id,
                "spanId": span_id(seq),
                "parentSpanId": parent,
                "name": name,
                "attributes": attributes,
            }
        )
    return spans
