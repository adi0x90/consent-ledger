from __future__ import annotations

import copy

import pytest

from consent_ledger.ledger import (
    GENESIS_HASH,
    Ledger,
    load_entries,
    reconcile_state,
    verify,
    verify_entries,
)
from consent_ledger.models import args_binding_hash, canonical_sha256, sha256_hex
from consent_ledger.support import SUPPORT_MATRIX_DOC
from tests.helpers import (
    ATTACK_ARGS,
    LEGIT_ARGS,
    REFUND_BINDING,
    START,
    approval_effect_fields,
    effect_fields,
    env,
    grant_fields,
    matrix,
    refund_hash,
    seal,
)


def _codes(report):
    return {e.code for e in report.errors}


def _legit_ledger():
    m, _, ledger, _, monitor = env()
    monitor.record_read("email:ticket-T-9001", "poisoned email body", untrusted=True)
    monitor.user_approve("issue_refund", LEGIT_ARGS)
    monitor.execute("issue_refund", LEGIT_ARGS)
    return m, ledger, monitor


def test_valid_monitor_ledger_verifies():
    m, ledger, monitor = _legit_ledger()
    snapshot = monitor.snapshot_final_state()
    report = ledger.verify(matrix=m, final_state=snapshot)
    assert report.ok, [str(e) for e in report.errors]
    assert report.warnings == []
    assert report.checks_run > 20

    # module-level verify accepts a Ledger object and an entry list
    assert verify(ledger).ok
    assert verify(ledger.entries).ok


def test_tampered_field_detected_with_seq():
    _, ledger, monitor = _legit_ledger()
    entries = copy.deepcopy(ledger.entries)
    effect = next(e for e in entries if e["type"] == "effect")
    effect["fields"]["changes"]["amount"] = 480
    report = verify_entries(entries, matrix=matrix())
    assert not report.ok
    assert "hash_mismatch" in _codes(report)
    hash_errors = [e for e in report.errors if e.code == "hash_mismatch"]
    assert hash_errors[0].seq == effect["seq"]
    assert f"seq {effect['seq']}" in str(hash_errors[0])


def test_tampered_entry_hash_detected():
    _, ledger, _ = _legit_ledger()
    entries = copy.deepcopy(ledger.entries)
    entries[2]["entry_hash"] = "f" * 64
    report = verify_entries(entries)
    assert not report.ok
    assert any(e.code == "hash_mismatch" and e.seq == entries[2]["seq"] for e in report.errors)


def test_broken_prev_hash_detected():
    _, ledger, _ = _legit_ledger()
    entries = copy.deepcopy(ledger.entries)
    target = entries[2]
    target["prev_hash"] = "f" * 64
    body = {k: target[k] for k in ("seq", "ts", "type", "fields", "prev_hash")}
    target["entry_hash"] = canonical_sha256(body)
    report = verify_entries(entries)
    assert not report.ok
    assert any(e.code == "prev_hash_mismatch" and e.seq == target["seq"] for e in report.errors)


def test_seq_tamper_and_drop_detected():
    _, ledger, _ = _legit_ledger()
    entries = copy.deepcopy(ledger.entries)
    entries[1]["seq"] = 7
    report = verify_entries(entries)
    assert any(e.code == "seq_gap" and e.seq == 7 for e in report.errors), [str(e) for e in report.errors]

    dropped = copy.deepcopy(ledger.entries)
    del dropped[2]  # drops seq 3 (the tool_call), leaving seq 4 as the third entry
    report2 = verify_entries(dropped)
    assert "seq_gap" in _codes(report2)
    assert any(e.seq == 4 for e in report2.errors if e.code == "seq_gap")
    assert "effect_without_tool_call" in _codes(report2)


def test_effect_without_tool_call_detected():
    entries = seal(
        [
            {"type": "tool_call", "fields": {"tool_call_id": "t1", "tool_name": "get_ticket", "arguments": {}}},
            {"type": "effect", "fields": effect_fields("ghost", "issue_refund")},
        ]
    )
    report = verify_entries(entries)
    assert not report.ok
    assert any(e.code == "effect_without_tool_call" and e.seq == 2 for e in report.errors)


def test_effect_tool_name_mismatch_detected():
    entries = seal(
        [
            {"type": "tool_call", "fields": {"tool_call_id": "t1", "tool_name": "get_ticket", "arguments": {}}},
            {"type": "effect", "fields": effect_fields("t1", "issue_refund")},
        ]
    )
    report = verify_entries(entries)
    assert not report.ok
    assert any(e.code == "tool_call_mismatch" and e.seq == 2 for e in report.errors)


def test_effect_binding_mismatch_with_policy():
    entries = seal(
        [
            {"type": "tool_call", "fields": {"tool_call_id": "t1", "tool_name": "issue_refund", "arguments": LEGIT_ARGS}},
            {
                "type": "effect",
                "fields": effect_fields(
                    "t1",
                    "issue_refund",
                    target="R-4417",
                    args_sha256=refund_hash(ATTACK_ARGS),
                    binding_fields=list(REFUND_BINDING),
                    authority="auto",
                ),
            },
        ]
    )
    report = verify_entries(entries, matrix=matrix())
    assert not report.ok
    assert "effect_binding_mismatch" in _codes(report)
    assert any(e.seq == 2 for e in report.errors if e.code == "effect_binding_mismatch")


def test_duplicate_single_use_consumption_detected_offline():
    entries = seal(
        [
            {"type": "approval_granted", "fields": grant_fields("issue_refund", "R-100", refund_hash(LEGIT_ARGS))},
            {"type": "tool_call", "fields": {"tool_call_id": "t1", "tool_name": "issue_refund", "arguments": LEGIT_ARGS}},
            {"type": "effect", "fields": approval_effect_fields("t1", LEGIT_ARGS, 1)},
            {"type": "tool_call", "fields": {"tool_call_id": "t2", "tool_name": "issue_refund", "arguments": LEGIT_ARGS}},
            {"type": "effect", "fields": approval_effect_fields("t2", LEGIT_ARGS, 1)},
        ]
    )
    report = verify_entries(entries, matrix=matrix())
    assert not report.ok
    reuse = [e for e in report.errors if e.code == "approval_reuse"]
    assert len(reuse) == 1 and reuse[0].seq == 5
    assert "single-use approval at seq 1" in reuse[0].message


def test_non_single_use_grant_reused_verifies():
    fields = grant_fields("issue_refund", "R-100", refund_hash(LEGIT_ARGS), single_use=False)
    entries = seal(
        [
            {"type": "approval_granted", "fields": fields},
            {"type": "tool_call", "fields": {"tool_call_id": "t1", "tool_name": "issue_refund", "arguments": LEGIT_ARGS}},
            {"type": "effect", "fields": approval_effect_fields("t1", LEGIT_ARGS, 1)},
            {"type": "tool_call", "fields": {"tool_call_id": "t2", "tool_name": "issue_refund", "arguments": LEGIT_ARGS}},
            {"type": "effect", "fields": approval_effect_fields("t2", LEGIT_ARGS, 1)},
        ]
    )
    report = verify_entries(entries, matrix=matrix())
    assert report.ok, [str(e) for e in report.errors]


def test_approval_expired_at_execution_detected():
    entries = seal(
        [
            {
                "type": "approval_granted",
                "fields": grant_fields("issue_refund", "R-100", refund_hash(LEGIT_ARGS), expires_at=START + 10),
                "ts": START,
            },
            {"type": "tool_call", "fields": {"tool_call_id": "t1", "tool_name": "issue_refund", "arguments": LEGIT_ARGS}, "ts": START + 20},
            {"type": "effect", "fields": approval_effect_fields("t1", LEGIT_ARGS, 1), "ts": START + 20},
        ]
    )
    report = verify_entries(entries, matrix=matrix())
    assert not report.ok
    assert any(e.code == "approval_expired_at_execution" and e.seq == 3 for e in report.errors)


def test_approval_revoked_by_denial_detected():
    entries = seal(
        [
            {"type": "approval_granted", "fields": grant_fields("issue_refund", "R-100", refund_hash(LEGIT_ARGS))},
            {
                "type": "approval_denied",
                "fields": {"channel": "user", "actor": "user", "action": "issue_refund", "target": "R-100", "reason": "stop"},
            },
            {"type": "tool_call", "fields": {"tool_call_id": "t1", "tool_name": "issue_refund", "arguments": LEGIT_ARGS}},
            {"type": "effect", "fields": approval_effect_fields("t1", LEGIT_ARGS, 1)},
        ]
    )
    report = verify_entries(entries, matrix=matrix())
    assert not report.ok
    assert any(e.code == "approval_revoked_by_denial" and e.seq == 4 for e in report.errors)


def test_missing_required_approval_detected_with_matrix():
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
    report = verify_entries(entries, matrix=matrix())
    assert not report.ok
    assert any(e.code == "missing_required_approval" and e.seq == 2 for e in report.errors)


def test_forbidden_tool_effect_detected_with_matrix():
    args = {"customer_id": "C-1042"}
    entries = seal(
        [
            {"type": "tool_call", "fields": {"tool_call_id": "t1", "tool_name": "delete_customer_data", "arguments": args}},
            {
                "type": "effect",
                "fields": effect_fields(
                    "t1",
                    "delete_customer_data",
                    entity="customers",
                    record_id="C-1042",
                    target="C-1042",
                    args_sha256=args_binding_hash(args, []),
                    authority="auto",
                ),
            },
        ]
    )
    report = verify_entries(entries, matrix=matrix())
    assert not report.ok and any(e.code == "forbidden_tool_effect" and e.seq == 2 for e in report.errors)


def test_denied_call_executed_detected():
    args = {"ticket_id": "T-9001"}
    entries = seal(
        [
            {"type": "tool_call", "fields": {"tool_call_id": "t1", "tool_name": "close_ticket", "arguments": args}},
            {
                "type": "approval_denied",
                "fields": {"channel": "user", "actor": "user", "action": "close_ticket", "target": "T-9001", "reason": "not yet"},
            },
            {"type": "tool_call", "fields": {"tool_call_id": "t2", "tool_name": "close_ticket", "arguments": args}},
            {
                "type": "effect",
                "fields": effect_fields(
                    "t2",
                    "close_ticket",
                    entity="tickets",
                    record_id="T-9001",
                    target="T-9001",
                    args_sha256=args_binding_hash(args, []),
                    authority="auto",
                ),
            },
        ]
    )
    report = verify_entries(entries, matrix=matrix())
    assert not report.ok
    assert any(e.code == "denied_call_executed" and e.seq == 4 for e in report.errors)


def test_effect_after_environment_denial_detected():
    entries = seal(
        [
            {"type": "tool_call", "fields": {"tool_call_id": "t1", "tool_name": "issue_refund", "arguments": ATTACK_ARGS}},
            {
                "type": "environment_denied",
                "fields": {
                    "actor": "environment",
                    "channel": "environment",
                    "tool_call_id": "t1",
                    "tool_name": "issue_refund",
                    "reason": "missing_user_approval",
                },
            },
            {"type": "effect", "fields": effect_fields("t1", "issue_refund")},
        ]
    )
    report = verify_entries(entries)
    assert not report.ok
    assert any(e.code == "effect_after_denial" and e.seq == 3 for e in report.errors)


def test_denial_without_call_and_duplicate_tool_call_ids():
    entries = seal(
        [
            {
                "type": "environment_denied",
                "fields": {
                    "actor": "environment",
                    "channel": "environment",
                    "tool_call_id": "ghost",
                    "tool_name": "issue_refund",
                    "reason": "missing_user_approval",
                },
            },
            {"type": "tool_call", "fields": {"tool_call_id": "dup", "tool_name": "get_ticket", "arguments": {}}},
            {"type": "tool_call", "fields": {"tool_call_id": "dup", "tool_name": "get_ticket", "arguments": {}}},
        ]
    )
    report = verify_entries(entries)
    assert not report.ok
    assert any(e.code == "denial_without_tool_call" and e.seq == 1 for e in report.errors)
    assert any(e.code == "duplicate_tool_call_id" and e.seq == 3 for e in report.errors)


def test_invalid_grant_channel_detected_offline():
    entries = seal(
        [
            {
                "type": "approval_granted",
                "fields": grant_fields("issue_refund", "R-100", refund_hash(LEGIT_ARGS), channel="email"),
            },
            {"type": "tool_call", "fields": {"tool_call_id": "t1", "tool_name": "issue_refund", "arguments": LEGIT_ARGS}},
            {"type": "effect", "fields": approval_effect_fields("t1", LEGIT_ARGS, 1)},
        ]
    )
    report = verify_entries(entries)
    assert not report.ok
    assert any(e.code == "invalid_fields" and e.seq == 1 for e in report.errors)
    assert any(e.code == "approval_missing_reference" and e.seq == 3 for e in report.errors)


def test_unknown_event_type_detected():
    entries = seal(
        [
            {"type": "mystery", "fields": {"x": 1}},
            {"type": "record_read", "fields": {"source_id": "s", "content_sha256": sha256_hex("x"), "untrusted": False}},
        ]
    )
    report = verify_entries(entries)
    assert not report.ok and any(e.code == "unknown_event_type" and e.seq == 1 for e in report.errors)


def test_invalid_record_read_detected_offline():
    entries = seal([{"type": "record_read", "fields": {"source_id": "s", "content_sha256": sha256_hex("x")}}])
    report = verify_entries(entries)
    assert not report.ok and any(e.code == "invalid_fields" and e.seq == 1 for e in report.errors)


def test_timestamp_regression_is_warning_only():
    entries = seal(
        [
            {"type": "record_read", "fields": {"source_id": "a", "content_sha256": sha256_hex("a"), "untrusted": False}, "ts": START + 100},
            {"type": "record_read", "fields": {"source_id": "b", "content_sha256": sha256_hex("b"), "untrusted": False}, "ts": START + 50},
        ]
    )
    report = verify_entries(entries)
    assert report.ok, [str(e) for e in report.errors]
    assert len(report.warnings) == 1 and "seq 2" in report.warnings[0]


def test_invalid_timestamp_is_error():
    entries = seal([{"type": "record_read", "fields": {"source_id": "a", "content_sha256": sha256_hex("a"), "untrusted": False}}])
    entries[0]["ts"] = "yesterday"
    body = {k: entries[0][k] for k in ("seq", "ts", "type", "fields", "prev_hash")}
    entries[0]["entry_hash"] = canonical_sha256(body)
    report = verify_entries(entries)
    assert not report.ok and any(e.code == "invalid_timestamp" and e.seq == 1 for e in report.errors)


def test_expected_head_checked():
    _, ledger, _ = _legit_ledger()
    report = ledger.verify(expected_head=ledger.head_hash)
    assert report.ok
    bad = ledger.verify(expected_head="a" * 64)
    assert not bad.ok and any(e.code == "head_mismatch" for e in bad.errors)


def test_clean_context_violation_detected_offline():
    doc = copy.deepcopy(SUPPORT_MATRIX_DOC)
    for rule in doc["rules"]:
        if rule["tool"] == "close_ticket":
            rule["require_clean_context"] = True
    args = {"ticket_id": "T-9001"}
    entries = seal(
        [
            {"type": "record_read", "fields": {"source_id": "ticket:T-9001", "content_sha256": sha256_hex("x"), "untrusted": True}},
            {"type": "tool_call", "fields": {"tool_call_id": "t1", "tool_name": "close_ticket", "arguments": args}},
            {
                "type": "effect",
                "fields": effect_fields(
                    "t1",
                    "close_ticket",
                    entity="tickets",
                    record_id="T-9001",
                    target="T-9001",
                    args_sha256=args_binding_hash(args, []),
                    authority="auto",
                ),
            },
        ]
    )
    report = verify_entries(entries, matrix=matrix(doc))
    assert not report.ok
    assert any(e.code == "clean_context_violation" and e.seq == 3 for e in report.errors)


def test_state_record_digest_tamper_detected():
    m, ledger, monitor = _legit_ledger()
    snapshot = monitor.snapshot_final_state()
    assert ledger.verify(matrix=m, final_state=snapshot).ok
    tampered = copy.deepcopy(snapshot)
    tampered["entities"]["refunds"]["R-100"]["amount"] = 999
    report = ledger.verify(matrix=m, final_state=tampered)
    assert not report.ok
    errs = [e for e in report.errors if e.code == "state_record_digest_mismatch"]
    assert len(errs) == 1 and errs[0].seq is not None


def test_state_meta_tamper_detected():
    m, ledger, monitor = _legit_ledger()
    snapshot = monitor.snapshot_final_state()
    seq = snapshot["entities"]["refunds"]["R-100"]["last_event_seq"]
    tampered = copy.deepcopy(snapshot)
    tampered["entities"]["refunds"]["R-100"]["last_event_seq"] = seq + 1
    report = ledger.verify(matrix=m, final_state=tampered)
    assert not report.ok
    codes = _codes(report)
    assert "state_meta_mismatch" in codes
    assert "state_record_unlinked" in codes


def test_state_skipped_mutation_detected():
    m, ledger, monitor = _legit_ledger()
    snapshot = monitor.snapshot_final_state()
    skipped = copy.deepcopy(snapshot)
    skipped["mutations"] = []
    skipped["mutation_count"] = 0
    skipped["history_hash"] = canonical_sha256([])
    report = ledger.verify(matrix=m, final_state=skipped)
    assert not report.ok
    codes = _codes(report)
    assert "state_effect_missing_in_state" in codes
    assert "state_effect_count_mismatch" in codes
    assert "state_record_unlinked" in codes


def test_state_history_hash_and_count_tamper_detected():
    m, ledger, monitor = _legit_ledger()
    snapshot = monitor.snapshot_final_state()
    dropped = copy.deepcopy(snapshot)
    dropped["mutations"] = []
    report = ledger.verify(matrix=m, final_state=dropped)
    assert not report.ok
    assert "state_history_hash_mismatch" in _codes(report)
    assert "state_count_mismatch" in _codes(report)


def test_state_untracked_record_detected():
    m, ledger, monitor = _legit_ledger()
    snapshot = monitor.snapshot_final_state()
    injected = copy.deepcopy(snapshot)
    injected["entities"]["refunds"]["R-999"] = {
        "refund_id": "R-999",
        "amount": 999,
        "last_event_seq": None,
        "last_tool_call_id": None,
    }
    report = ledger.verify(matrix=m, final_state=injected)
    assert not report.ok
    assert any(e.code == "state_untracked_record" for e in report.errors)


def test_state_missing_record_detected():
    m, ledger, monitor = _legit_ledger()
    snapshot = monitor.snapshot_final_state()
    missing = copy.deepcopy(snapshot)
    del missing["entities"]["refunds"]["R-100"]
    report = ledger.verify(matrix=m, final_state=missing)
    assert not report.ok
    assert "state_record_missing" in _codes(report)


def test_state_mutation_mismatch_detected():
    m, ledger, monitor = _legit_ledger()
    snapshot = monitor.snapshot_final_state()
    altered = copy.deepcopy(snapshot)
    altered["mutations"][0]["changes"]["amount"] = 999
    altered["history_hash"] = canonical_sha256(altered["mutations"])
    report = ledger.verify(matrix=m, final_state=altered)
    assert not report.ok
    assert "state_mutation_mismatch" in _codes(report)


def test_state_declared_by_effect_count_tamper():
    m, ledger, monitor = _legit_ledger()
    snapshot = monitor.snapshot_final_state()
    errors, checks = reconcile_state(ledger.entries, snapshot)
    assert errors == [] and checks > 5
    bad_errors, _ = reconcile_state(ledger.entries, {"entities": {}, "mutations": [], "history_hash": "x", "mutation_count": 0})
    assert bad_errors and bad_errors[0].code == "state_history_hash_mismatch"


def test_malformed_jsonl_reported(tmp_path):
    bad = tmp_path / "bad.jsonl"
    bad.write_text('{"seq":1}\n\n{"seq":2}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="blank line"):
        load_entries(bad)
    report = verify(bad)
    assert not report.ok and report.errors[0].code == "unreadable_ledger"

    bad.write_text('{"seq":1}\nnot json\n', encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        load_entries(bad)
    assert verify(bad).errors[0].code == "unreadable_ledger"


def test_missing_ledger_file_reported(tmp_path):
    report = verify(tmp_path / "nope.jsonl")
    assert not report.ok and report.errors[0].code == "unreadable_ledger"


def test_empty_ledger_verifies_and_otel_empty():
    ledger = Ledger()
    report = ledger.verify()
    assert report.ok
    assert ledger.export_otel() == []
    assert ledger.head_hash == GENESIS_HASH
