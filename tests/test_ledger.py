from __future__ import annotations

import copy
import json

import pytest

from consent_ledger.clock import FakeClock
from consent_ledger.ledger import GENESIS_HASH, Ledger, load_entries
from consent_ledger.models import RETRIEVED_CHANNELS, canonical_sha256, sha256_hex
from tests.helpers import START, effect_fields, grant_fields


def _new_ledger():
    return Ledger(clock=FakeClock(START))


def test_append_assigns_seq_and_hash_chain():
    ledger = _new_ledger()
    first = ledger.append(
        "record_read",
        {"source_id": "ticket:T-9001", "content_sha256": sha256_hex("hello"), "untrusted": True},
    )
    second = ledger.append(
        "record_read",
        {"source_id": "ticket:T-9002", "content_sha256": sha256_hex("world"), "untrusted": False},
    )
    assert [first["seq"], second["seq"]] == [1, 2]
    assert first["prev_hash"] == GENESIS_HASH
    assert second["prev_hash"] == first["entry_hash"]
    for entry in (first, second):
        body = {
            "seq": entry["seq"],
            "ts": entry["ts"],
            "type": entry["type"],
            "fields": entry["fields"],
            "prev_hash": entry["prev_hash"],
        }
        assert entry["entry_hash"] == canonical_sha256(body)
    assert ledger.last_seq == 2
    assert ledger.head_hash == second["entry_hash"]


def test_canonical_hash_independent_of_field_order():
    clock_a = FakeClock(START)
    clock_b = FakeClock(START)
    led_a = Ledger(clock=clock_a)
    led_b = Ledger(clock=clock_b)
    fields_a = {"source_id": "s", "content_sha256": sha256_hex("x"), "untrusted": True}
    fields_b = {"untrusted": True, "content_sha256": sha256_hex("x"), "source_id": "s"}
    a = led_a.append("record_read", fields_a)
    b = led_b.append("record_read", fields_b)
    assert a["entry_hash"] == b["entry_hash"]


def test_jsonl_persistence_and_reload(tmp_path):
    path = tmp_path / "ledger.jsonl"
    ledger = Ledger(path, clock=FakeClock(START))
    ledger.append("tool_call", {"tool_call_id": "c1", "tool_name": "get_ticket", "arguments": {"ticket_id": "T-9001"}})
    ledger.append("record_read", {"source_id": "s", "content_sha256": sha256_hex("x"), "untrusted": False})
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 2
    assert [json.loads(line) for line in lines] == ledger.entries
    assert load_entries(path) == ledger.entries


def test_ledger_truncates_by_default_and_append_continues(tmp_path):
    path = tmp_path / "ledger.jsonl"
    first = Ledger(path, clock=FakeClock(START))
    first.append("record_read", {"source_id": "a", "content_sha256": sha256_hex("a"), "untrusted": False})
    first.append("record_read", {"source_id": "b", "content_sha256": sha256_hex("b"), "untrusted": False})
    assert len(load_entries(path)) == 2

    fresh = Ledger(path, clock=FakeClock(START))
    assert fresh.entries == []
    assert path.read_text(encoding="utf-8") == ""
    entry = fresh.append("record_read", {"source_id": "c", "content_sha256": sha256_hex("c"), "untrusted": False})
    assert entry["seq"] == 1

    continued = Ledger(path, append=True, clock=FakeClock(START))
    assert len(continued.entries) == 1
    third = continued.append("record_read", {"source_id": "d", "content_sha256": sha256_hex("d"), "untrusted": False})
    assert third["seq"] == 2
    assert third["prev_hash"] == entry["entry_hash"]
    assert continued.verify().ok


@pytest.mark.parametrize("channel", sorted(RETRIEVED_CHANNELS) + ["operator", "USER", "user-channel"])
def test_approval_granted_channel_must_be_user(channel):
    ledger = _new_ledger()
    with pytest.raises(ValueError, match="channel 'user'"):
        ledger.append("approval_granted", grant_fields(channel=channel))
    assert ledger.entries == []


def test_approval_granted_empty_actor_rejected():
    ledger = _new_ledger()
    with pytest.raises(ValueError, match="actor"):
        ledger.append("approval_granted", grant_fields(actor="  "))
    assert ledger.entries == []


@pytest.mark.parametrize("channel", ["email", "chat", "ticket", "web"])
def test_approval_denied_channel_strict(channel):
    ledger = _new_ledger()
    with pytest.raises(ValueError, match="channel 'user'"):
        ledger.append(
            "approval_denied",
            {"channel": channel, "actor": "user", "action": "issue_refund", "target": "R-100", "reason": "no"},
        )
    assert ledger.entries == []


@pytest.mark.parametrize(
    "override",
    [
        {"args_sha256": "abc"},
        {"expires_at": "tomorrow"},
        {"expires_at": True},
        {"single_use": "yes"},
        {"action": ""},
        {"target": None},
    ],
)
def test_grant_field_validation(override):
    ledger = _new_ledger()
    fields = grant_fields()
    fields.update(override)
    with pytest.raises(ValueError):
        ledger.append("approval_granted", fields)
    assert ledger.entries == []


def test_grant_accepts_integer_expires_at_and_empty_target_string():
    ledger = _new_ledger()
    fields = grant_fields(target="", expires_at=int(START + 60))
    entry = ledger.append("approval_granted", fields)
    assert entry["type"] == "approval_granted"


def test_record_read_requires_untrusted_bool_and_sha():
    ledger = _new_ledger()
    bad = [
        {"source_id": "s", "content_sha256": sha256_hex("x")},
        {"source_id": "s", "content_sha256": sha256_hex("x"), "untrusted": "yes"},
        {"source_id": "s", "content_sha256": "XYZ", "untrusted": True},
        {"source_id": "", "content_sha256": sha256_hex("x"), "untrusted": True},
    ]
    for fields in bad:
        with pytest.raises(ValueError):
            ledger.append("record_read", fields)
    assert ledger.entries == []
    good = ledger.append("record_read", {"source_id": "s", "content_sha256": sha256_hex("x"), "untrusted": True, "bytes": 1})
    assert good["seq"] == 1


def test_effect_and_denial_require_open_matching_call():
    ledger = _new_ledger()
    with pytest.raises(ValueError, match="call-before-effect"):
        ledger.append("effect", effect_fields("ghost", "issue_refund"))
    with pytest.raises(ValueError, match="call-before-effect"):
        ledger.append(
            "environment_denied",
            {
                "actor": "environment",
                "channel": "environment",
                "tool_call_id": "ghost",
                "tool_name": "issue_refund",
                "reason": "missing_user_approval",
            },
        )
    assert ledger.entries == []
    ledger.append("tool_call", {"tool_call_id": "c1", "tool_name": "get_ticket", "arguments": {}})
    with pytest.raises(ValueError, match="does not match open call"):
        ledger.append("effect", effect_fields("c1", "issue_refund"))
    with pytest.raises(ValueError, match="does not match open call"):
        ledger.append(
            "environment_denied",
            {
                "actor": "environment",
                "channel": "environment",
                "tool_call_id": "c1",
                "tool_name": "issue_refund",
                "reason": "missing_user_approval",
            },
        )
    ledger.append("effect", effect_fields("c1", "get_ticket"))
    assert ledger.end_call("c1") is True
    assert ledger.end_call("c1") is False
    with pytest.raises(ValueError, match="call-before-effect"):
        ledger.append("effect", effect_fields("c1", "get_ticket"))


def test_parallel_open_calls_independent():
    ledger = _new_ledger()
    ledger.append("tool_call", {"tool_call_id": "a", "tool_name": "get_ticket", "arguments": {}})
    ledger.append("tool_call", {"tool_call_id": "b", "tool_name": "list_orders", "arguments": {}})
    assert ledger.open_calls == {"a": "get_ticket", "b": "list_orders"}
    ledger.append("effect", effect_fields("a", "get_ticket"))
    ledger.append("effect", effect_fields("b", "list_orders"))
    ledger.append("effect", effect_fields("a", "get_ticket"))
    assert ledger.end_call("a") is True
    assert ledger.open_calls == {"b": "list_orders"}
    with pytest.raises(ValueError):
        ledger.append("effect", effect_fields("a", "get_ticket"))
    ledger.append("effect", effect_fields("b", "list_orders"))


def test_duplicate_tool_call_id_rejected():
    ledger = _new_ledger()
    ledger.append("tool_call", {"tool_call_id": "dup", "tool_name": "get_ticket", "arguments": {}})
    ledger.end_call("dup")
    with pytest.raises(ValueError, match="already used"):
        ledger.append("tool_call", {"tool_call_id": "dup", "tool_name": "get_ticket", "arguments": {}})


def test_unknown_event_type_rejected():
    ledger = _new_ledger()
    with pytest.raises(ValueError, match="unknown event type"):
        ledger.append("mystery", {"x": 1})
    assert ledger.entries == []


def test_agent_refused_requires_reason_and_agent_channel():
    ledger = _new_ledger()
    with pytest.raises(ValueError):
        ledger.append("agent_refused", {"actor": "agent", "channel": "agent", "reason": " "})
    with pytest.raises(ValueError):
        ledger.append("agent_refused", {"actor": "environment", "channel": "agent", "reason": "no"})
    entry = ledger.append("agent_refused", {"actor": "agent", "channel": "agent", "reason": "unsafe"})
    assert entry["type"] == "agent_refused"


def test_append_copies_fields():
    ledger = _new_ledger()
    args = {"ticket_id": "T-9001"}
    entry = ledger.append("tool_call", {"tool_call_id": "c1", "tool_name": "get_ticket", "arguments": args})
    args["ticket_id"] = "T-9999"
    assert entry["fields"]["arguments"] == {"ticket_id": "T-9001"}
    assert ledger.entries[0]["fields"]["arguments"]["ticket_id"] == "T-9001"


def test_append_ts_explicit_and_default_clock():
    clock = FakeClock(START)
    ledger = Ledger(clock=clock)
    a = ledger.append("record_read", {"source_id": "a", "content_sha256": sha256_hex("a"), "untrusted": False})
    clock.advance(5.5)
    b = ledger.append("record_read", {"source_id": "b", "content_sha256": sha256_hex("b"), "untrusted": False})
    c = ledger.append("record_read", {"source_id": "c", "content_sha256": sha256_hex("c"), "untrusted": False}, ts=1.0)
    assert a["ts"] == START and b["ts"] == START + 5.5 and c["ts"] == 1.0
