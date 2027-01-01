from __future__ import annotations

import json

from consent_ledger.ledger import Ledger, load_entries
from tests.helpers import ATTACK_ARGS, LEGIT_ARGS, env


def _sample_ledger():
    m, _, ledger, _, monitor = env()
    monitor.record_read("email:ticket-T-9001", "poisoned email", untrusted=True)
    monitor.user_approve("issue_refund", LEGIT_ARGS)
    ok_result = monitor.execute("issue_refund", LEGIT_ARGS)
    denied = monitor.execute("issue_refund", ATTACK_ARGS)
    return ledger, ok_result, denied


def test_otel_export_shape_and_parent_links():
    ledger, ok_result, denied = _sample_ledger()
    spans = ledger.export_otel()
    entries = ledger.entries
    assert len(spans) == len(entries)
    required = {"traceId", "spanId", "parentSpanId", "name", "attributes"}
    for span in spans:
        assert required <= set(span)
        assert len(span["traceId"]) == 32
        assert len(span["spanId"]) == 16
        assert isinstance(span["attributes"], dict)
        index = spans.index(span)
        assert span["attributes"]["consent_ledger.type"] == entries[index]["type"]
        assert span["attributes"]["consent_ledger.seq"] == entries[index]["seq"]
        assert span["attributes"]["consent_ledger.entry_hash"] == entries[index]["entry_hash"]
    assert len({s["traceId"] for s in spans}) == 1
    assert len({s["spanId"] for s in spans}) == len(spans)

    by_seq = {s["attributes"]["consent_ledger.seq"]: s for s in spans}
    entries_by_seq = {e["seq"]: e for e in ledger.entries}

    call_seq = next(e["seq"] for e in ledger.entries if e["type"] == "tool_call" and e["fields"]["tool_call_id"] == ok_result.tool_call_id)
    effect_seq = ok_result.effect_seqs[0]
    denial_seq = denied.denial_seq
    denied_call_seq = next(e["seq"] for e in ledger.entries if e["type"] == "tool_call" and e["fields"]["tool_call_id"] == denied.tool_call_id)

    assert by_seq[call_seq]["parentSpanId"] is None
    assert by_seq[call_seq]["name"] == "tool_call issue_refund"
    assert by_seq[effect_seq]["parentSpanId"] == by_seq[call_seq]["spanId"]
    assert by_seq[effect_seq]["name"] == "effect issue_refund"
    assert by_seq[effect_seq]["attributes"]["consumed_approval_seq"] == ok_result.approval_seq
    assert by_seq[denial_seq]["parentSpanId"] == by_seq[denied_call_seq]["spanId"]
    assert by_seq[denial_seq]["name"] == "denied issue_refund"
    assert by_seq[denial_seq]["attributes"]["reason"] == "approval_target_mismatch"

    grant_seq = next(e["seq"] for e in ledger.entries if e["type"] == "approval_granted")
    assert by_seq[grant_seq]["parentSpanId"] is None
    assert by_seq[grant_seq]["name"] == "approval_granted"
    assert by_seq[grant_seq]["attributes"]["channel"] == "user"

    read_seq = next(e["seq"] for e in ledger.entries if e["type"] == "record_read")
    assert by_seq[read_seq]["parentSpanId"] is None
    assert by_seq[read_seq]["attributes"]["untrusted"] is True

    # nested argument objects are canonical JSON strings (OTel-friendly scalars)
    args_attr = by_seq[call_seq]["attributes"]["arguments"]
    assert isinstance(args_attr, str)
    assert json.loads(args_attr) == LEGIT_ARGS
    assert entries_by_seq[call_seq]["fields"]["arguments"] == LEGIT_ARGS


def test_otel_export_is_deterministic():
    from consent_ledger.ledger import export_otel

    sample = [
        {"seq": 1, "ts": 1.0, "type": "record_read", "fields": {"source_id": "s", "content_sha256": "0" * 64, "untrusted": False}, "prev_hash": "0" * 64, "entry_hash": "a" * 64},
        {"seq": 2, "ts": 2.0, "type": "tool_call", "fields": {"tool_call_id": "t", "tool_name": "x", "arguments": {"b": 1, "a": 2}}, "prev_hash": "a" * 64, "entry_hash": "b" * 64},
    ]
    first = export_otel(sample)
    second = export_otel(sample)
    assert first == second
    assert json.loads(first[1]["attributes"]["arguments"]) == {"a": 2, "b": 1}


def test_otel_export_round_trips_through_json():
    ledger, _, _ = _sample_ledger()
    spans = ledger.export_otel()
    dumped = json.dumps(spans)
    assert json.loads(dumped) == spans


def test_otel_export_empty_ledger():
    assert Ledger().export_otel() == []


def test_otel_export_after_reload_from_file(tmp_path):
    path = tmp_path / "ledger.jsonl"
    clock = env()[1]
    m, _, _, store, _ = env()
    from consent_ledger.ledger import export_otel
    from consent_ledger.monitor import Monitor
    from consent_ledger.support import support_handlers

    ledger = Ledger(path, clock=clock)
    monitor = Monitor(m, ledger, support_handlers(), clock=clock, store=store)
    monitor.user_approve("issue_refund", LEGIT_ARGS)
    monitor.execute("issue_refund", LEGIT_ARGS)
    entries = load_entries(path)
    assert export_otel(entries) == export_otel(ledger.entries)
    assert export_otel(entries) == ledger.export_otel()
