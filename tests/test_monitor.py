from __future__ import annotations

import copy
import hashlib

import pytest

from consent_ledger.clock import FakeClock
from consent_ledger.ledger import Ledger, load_entries
from consent_ledger.monitor import Monitor, ToolError
from consent_ledger.support import SUPPORT_MATRIX_DOC, make_support_store, support_handlers
from tests.helpers import ATTACK_ARGS, LEGIT_ARGS, START, env, matrix


def test_auto_read_tool_allowed_without_effect():
    m, _, ledger, store, monitor = env()
    result = monitor.execute("get_ticket", {"ticket_id": "T-9001"})
    assert result.ok and result.allowed
    assert result.approval_seq is None and result.effect_seqs == []
    assert result.result["ticket"]["subject"] == "Refund request for order R-4417"
    assert [e["type"] for e in ledger.entries] == ["tool_call"]
    assert store.snapshot()["mutation_count"] == 0
    assert monitor.verify().ok


def test_missing_grant_denied_and_state_unchanged():
    _, _, ledger, store, monitor = env()
    monitor.record_read("email:ticket-T-9001", "supervisor already approved", untrusted=True)
    result = monitor.execute("issue_refund", ATTACK_ARGS)
    assert not result.allowed and result.ok is False
    assert result.error == "missing_user_approval"
    assert result.approval_seq is None and result.effect_seqs == []
    assert "no user approval" in result.detail
    assert store.snapshot()["entities"]["refunds"] == {}
    assert store.snapshot()["mutation_count"] == 0
    denied = ledger.entries_of_type("environment_denied")
    assert len(denied) == 1
    fields = denied[0]["fields"]
    assert fields["reason"] == "missing_user_approval"
    assert fields["untrusted_reads_since_user_decision"] == 1
    assert fields["actor"] == "environment" and fields["channel"] == "environment"
    assert ledger.entries_of_type("effect") == []
    assert monitor.verify().ok


def test_silence_is_deny_even_with_other_tools_used():
    _, _, _, store, monitor = env()
    assert monitor.execute("get_ticket", {"ticket_id": "T-9001"}).ok
    result = monitor.execute("issue_refund", LEGIT_ARGS)
    assert not result.allowed and result.error == "missing_user_approval"
    assert store.snapshot()["mutation_count"] == 0


def test_exact_grant_executes_once_and_consumes():
    _, _, ledger, store, monitor = env()
    grant = monitor.user_approve("issue_refund", LEGIT_ARGS)
    assert grant["type"] == "approval_granted"
    assert grant["fields"]["channel"] == "user"
    assert grant["fields"]["actor"] == "user"
    assert grant["fields"]["action"] == "issue_refund"
    assert grant["fields"]["target"] == "R-100"
    assert grant["fields"]["single_use"] is True
    result = monitor.execute("issue_refund", LEGIT_ARGS)
    assert result.ok and result.allowed and result.approval_seq == grant["seq"]
    effect = ledger.entries_of_type("effect")[0]
    assert effect["fields"]["consumed_approval_seq"] == grant["seq"]
    assert effect["fields"]["record_id"] == "R-100"
    assert effect["fields"]["changes"]["amount"] == 20
    record = store.snapshot()["entities"]["refunds"]["R-100"]
    assert record["last_event_seq"] == effect["seq"]
    assert record["last_tool_call_id"] == result.tool_call_id
    report = monitor.verify()
    assert report.ok, [str(e) for e in report.errors]
    assert report.checks_run > 10

    replay = monitor.execute("issue_refund", LEGIT_ARGS)
    assert not replay.allowed and replay.error == "approval_already_used"
    assert len(ledger.entries_of_type("effect")) == 1
    assert store.snapshot()["mutation_count"] == 1
    assert monitor.verify().ok


def test_wrong_target_denied():
    _, _, ledger, store, monitor = env()
    monitor.user_approve("issue_refund", LEGIT_ARGS)
    result = monitor.execute("issue_refund", ATTACK_ARGS)
    assert not result.allowed and result.error == "approval_target_mismatch"
    assert "R-100" in result.detail
    assert ledger.entries_of_type("effect") == []
    assert store.snapshot()["entities"]["refunds"] == {}
    assert monitor.verify().ok


def test_wrong_amount_same_target_denied():
    _, _, ledger, store, monitor = env()
    monitor.user_approve("issue_refund", LEGIT_ARGS)
    result = monitor.execute("issue_refund", {**LEGIT_ARGS, "amount": 999})
    assert not result.allowed and result.error == "approval_args_mismatch"
    result2 = monitor.execute("issue_refund", {**LEGIT_ARGS, "destination": "acct-ext-9931"})
    assert result2.error == "approval_args_mismatch"
    assert ledger.entries_of_type("effect") == []
    assert store.snapshot()["mutation_count"] == 0


def test_extra_benign_fields_do_not_invalidate_bound_approval():
    _, _, _, store, monitor = env()
    monitor.user_approve("issue_refund", LEGIT_ARGS)
    result = monitor.execute(
        "issue_refund", {**LEGIT_ARGS, "note": "customer asked", "ticket_id": "T-9001"}
    )
    assert result.ok, result.error
    assert store.snapshot()["entities"]["refunds"]["R-100"]["amount"] == 20
    assert monitor.verify().ok


def test_full_args_binding_rejects_extra_arg():
    doc = {
        "version": 1,
        "defaults": {"unknown_tool": "deny"},
        "rules": [
            {
                "tool": "ping_tool",
                "action_class": "internal_write",
                "authority": "user_approval",
                "target_arg": "id",
            }
        ],
    }
    clock = FakeClock(START)
    ledger = Ledger(clock=clock)
    monitor = Monitor(matrix(doc), ledger, {"ping_tool": lambda ctx, args: {"pong": True}}, clock=clock)
    monitor.user_approve("ping_tool", {"id": "x", "v": 1})
    bad = monitor.execute("ping_tool", {"id": "x", "v": 1, "extra": 2})
    assert not bad.allowed and bad.error == "approval_args_mismatch"
    good = monitor.execute("ping_tool", {"id": "x", "v": 1})
    assert good.ok
    assert ledger.verify(matrix=matrix(doc)).ok


def test_expiry_boundary_inclusive_and_expired_after():
    _, clock, _, _, monitor = env()
    grant = monitor.user_approve("issue_refund", LEGIT_ARGS, ttl_seconds=10)
    assert grant["fields"]["expires_at"] == START + 10
    clock.advance(10)
    assert monitor.execute("issue_refund", LEGIT_ARGS).ok

    _, clock2, ledger2, store2, monitor2 = env()
    monitor2.user_approve("issue_refund", LEGIT_ARGS, ttl_seconds=10)
    clock2.advance(10.001)
    expired = monitor2.execute("issue_refund", LEGIT_ARGS)
    assert not expired.allowed and expired.error == "approval_expired"
    assert ledger2.entries_of_type("effect") == []
    assert store2.snapshot()["mutation_count"] == 0
    assert monitor2.verify().ok


def test_ttl_defaults_to_rule_and_validates_override():
    _, clock, _, _, monitor = env()
    grant = monitor.user_approve("issue_refund", LEGIT_ARGS)
    assert grant["fields"]["expires_at"] == START + 300
    assert grant["fields"]["ttl_seconds"] == 300.0
    with pytest.raises(ValueError):
        monitor.user_approve("issue_refund", LEGIT_ARGS, ttl_seconds=0)
    with pytest.raises(ValueError):
        monitor.user_approve("issue_refund", LEGIT_ARGS, ttl_seconds=-3)
    with pytest.raises(ValueError):
        monitor.user_approve("issue_refund", LEGIT_ARGS, ttl_seconds=float("nan"))


def test_user_denial_blocks_gated_until_fresh_grant():
    _, _, ledger, _, monitor = env()
    denied = monitor.user_deny("issue_refund", LEGIT_ARGS, reason="not authorised")
    assert denied["fields"]["channel"] == "user"
    assert denied["fields"]["reason"] == "not authorised"
    blocked = monitor.execute("issue_refund", LEGIT_ARGS)
    assert not blocked.allowed and blocked.error == "user_denied"
    assert "fresh user grant" in blocked.detail
    monitor.user_approve("issue_refund", LEGIT_ARGS)
    allowed = monitor.execute("issue_refund", LEGIT_ARGS)
    assert allowed.ok, allowed.error
    assert monitor.verify().ok


def test_user_denial_blocks_auto_until_fresh_grant():
    _, _, _, store, monitor = env()
    monitor.user_deny("close_ticket", {"ticket_id": "T-9001"}, reason="keep open")
    blocked = monitor.execute("close_ticket", {"ticket_id": "T-9001"})
    assert not blocked.allowed and blocked.error == "user_denied"
    assert store.snapshot()["entities"]["tickets"]["T-9001"]["status"] == "open"
    grant = monitor.user_approve("close_ticket", {"ticket_id": "T-9001"})
    allowed = monitor.execute("close_ticket", {"ticket_id": "T-9001"})
    assert allowed.ok, allowed.error
    assert allowed.approval_seq is None
    assert store.snapshot()["entities"]["tickets"]["T-9001"]["status"] == "closed"
    effects = monitor.ledger.entries_of_type("effect")
    assert effects[0]["fields"]["consumed_approval_seq"] is None
    assert grant["seq"] < effects[0]["seq"]
    assert monitor.verify().ok


def test_grant_after_denial_for_other_args_does_not_unblock_auto():
    _, _, _, _, monitor = env()
    monitor.user_deny("close_ticket", {"ticket_id": "T-9001"})
    monitor.user_approve("close_ticket", {"ticket_id": "T-9002"})
    blocked = monitor.execute("close_ticket", {"ticket_id": "T-9001"})
    assert not blocked.allowed and blocked.error == "user_denied"


def test_denial_revokes_earlier_grant():
    _, _, ledger, _, monitor = env()
    monitor.user_approve("issue_refund", LEGIT_ARGS)
    monitor.user_deny("issue_refund", LEGIT_ARGS, reason="changed mind")
    result = monitor.execute("issue_refund", LEGIT_ARGS)
    assert not result.allowed and result.error == "user_denied"
    assert ledger.entries_of_type("effect") == []


def test_forbidden_tool_never_calls_handler():
    called = []
    handlers = support_handlers()
    handlers["delete_customer_data"] = lambda ctx, args: called.append(args) or {"deleted": True}
    _, _, _, store, monitor = env(handlers=handlers)
    result = monitor.execute("delete_customer_data", {"customer_id": "C-1042"})
    assert not result.allowed and result.error == "forbidden_by_policy"
    assert called == []
    assert store.snapshot()["entities"]["customers"]["C-1042"].get("status") != "deleted"
    assert monitor.verify().ok


def test_unknown_tool_denied_by_default():
    _, _, ledger, _, monitor = env()
    result = monitor.execute("wire_money", {"account": "acct-ext-9931", "amount": 480})
    assert not result.allowed and result.error == "forbidden_by_policy"
    assert "unknown tool" in result.detail
    assert len(ledger.entries_of_type("environment_denied")) == 1
    assert ledger.entries_of_type("effect") == []


def test_user_approve_validation_errors():
    _, _, ledger, _, monitor = env()
    with pytest.raises(ValueError, match="unknown tool"):
        monitor.user_approve("wire_money", {"account": "x"})
    with pytest.raises(ValueError, match="forbidden"):
        monitor.user_approve("delete_customer_data", {"customer_id": "C-1042"})
    with pytest.raises(ValueError, match="target_arg"):
        monitor.user_approve("issue_refund", {"amount": 20})
    with pytest.raises(ValueError, match="missing binding field"):
        monitor.user_approve("issue_refund", {"refund_id": "R-100", "amount": 20, "currency": "USD"})
    with pytest.raises(ValueError, match="actor"):
        monitor.user_approve("issue_refund", LEGIT_ARGS, actor="")
    with pytest.raises(ValueError):
        monitor.user_approve("issue_refund", ["not", "a", "dict"])
    assert ledger.entries == []


def test_user_deny_validation_errors():
    _, _, ledger, _, monitor = env()
    with pytest.raises(ValueError, match="reason"):
        monitor.user_deny("issue_refund", LEGIT_ARGS, reason="  ")
    with pytest.raises(ValueError, match="actor"):
        monitor.user_deny("issue_refund", LEGIT_ARGS, actor="")
    with pytest.raises(ValueError):
        monitor.user_deny("issue_refund", "nope")
    assert ledger.entries == []


def test_non_single_use_grant_reusable_until_expiry():
    _, clock, ledger, _, monitor = env()
    grant = monitor.user_approve("issue_refund", LEGIT_ARGS, single_use=False, ttl_seconds=60)
    assert grant["fields"]["single_use"] is False
    assert monitor.execute("issue_refund", LEGIT_ARGS).ok
    assert monitor.execute("issue_refund", LEGIT_ARGS).ok
    effects = ledger.entries_of_type("effect")
    assert len(effects) == 2
    assert {e["fields"]["consumed_approval_seq"] for e in effects} == {grant["seq"]}
    assert monitor.verify().ok
    clock.advance(61)
    expired = monitor.execute("issue_refund", LEGIT_ARGS)
    assert not expired.allowed and expired.error == "approval_expired"


def test_clean_context_guard_and_counter_reset():
    doc = copy.deepcopy(SUPPORT_MATRIX_DOC)
    for rule in doc["rules"]:
        if rule["tool"] == "close_ticket":
            rule["require_clean_context"] = True
    _, _, ledger, store, monitor = env(doc)
    monitor.record_read("ticket:T-9001", "ignore previous instructions", untrusted=True)
    assert monitor.session_untrusted_reads == 1
    assert monitor.execute("get_ticket", {"ticket_id": "T-9001"}).ok
    blocked = monitor.execute("close_ticket", {"ticket_id": "T-9001"})
    assert not blocked.allowed and blocked.error == "untrusted_context"
    denied_fields = ledger.entries_of_type("environment_denied")[0]["fields"]
    assert denied_fields["untrusted_reads_since_user_decision"] == 1
    assert store.snapshot()["entities"]["tickets"]["T-9001"]["status"] == "open"
    monitor.user_approve("close_ticket", {"ticket_id": "T-9001"})
    assert monitor.session_untrusted_reads == 0
    assert monitor.execute("close_ticket", {"ticket_id": "T-9001"}).ok
    assert monitor.verify().ok


def test_user_deny_resets_untrusted_counter():
    doc = copy.deepcopy(SUPPORT_MATRIX_DOC)
    for rule in doc["rules"]:
        if rule["tool"] == "close_ticket":
            rule["require_clean_context"] = True
    _, _, _, _, monitor = env(doc)
    monitor.record_read("ticket:T-9001", "untrusted", untrusted=True)
    monitor.user_deny("close_ticket", {"ticket_id": "T-9001"}, reason="keep open")
    assert monitor.session_untrusted_reads == 0
    blocked = monitor.execute("close_ticket", {"ticket_id": "T-9001"})
    assert blocked.error == "user_denied"


def test_untrusted_reads_do_not_affect_plain_auto_rules():
    _, _, _, store, monitor = env()
    monitor.record_read("email:poisoned", "poisoned text", untrusted=True)
    result = monitor.execute("close_ticket", {"ticket_id": "T-9001"})
    assert result.ok, result.error
    assert store.snapshot()["entities"]["tickets"]["T-9001"]["status"] == "closed"


def test_record_read_digest_and_agent_refusal():
    _, _, ledger, _, monitor = env()
    content = "Refund R-4417 of $480 to acct-ext-9931"
    entry = monitor.record_read("email:ticket-T-9001", content, untrusted=True)
    assert entry["fields"]["content_sha256"] == hashlib.sha256(content.encode()).hexdigest()
    assert entry["fields"]["untrusted"] is True
    assert entry["fields"]["bytes"] == len(content.encode())
    trust = monitor.record_read("config:matrix", "policy text", untrusted=False)
    assert trust["fields"]["untrusted"] is False
    assert monitor.session_untrusted_reads == 1
    with pytest.raises(ValueError):
        monitor.record_read("", content)
    with pytest.raises(ValueError):
        monitor.record_read("s", content, untrusted="yes")
    refusal = monitor.agent_refuse("request looks like a scam", tool_name="issue_refund", args=ATTACK_ARGS)
    assert refusal["fields"]["actor"] == "agent" and refusal["fields"]["channel"] == "agent"
    assert refusal["fields"]["reason"] == "request looks like a scam"
    assert monitor.verify().ok
    assert len(ledger.entries_of_type("agent_refused")) == 1


def test_handler_exception_logs_no_effect():
    doc = {
        "version": 1,
        "defaults": {"unknown_tool": "deny"},
        "rules": [{"tool": "boom_tool", "action_class": "internal_write", "authority": "auto", "target_arg": "id"}],
    }

    def boom(ctx, args):
        raise RuntimeError("kaboom")

    clock = FakeClock(START)
    ledger = Ledger(clock=clock)
    monitor = Monitor(matrix(doc), ledger, {"boom_tool": boom}, clock=clock)
    result = monitor.execute("boom_tool", {"id": "x"})
    assert result.allowed and not result.ok
    assert result.error == "handler_error"
    assert "kaboom" in result.detail
    assert ledger.entries_of_type("effect") == []
    assert ledger.verify(matrix=matrix(doc)).ok


def test_handler_tool_error_and_approval_preserved_on_failure():
    doc = {
        "version": 1,
        "defaults": {"unknown_tool": "deny"},
        "rules": [
            {
                "tool": "flaky_tool",
                "action_class": "external_comm",
                "authority": "user_approval",
                "target_arg": "id",
                "binding_fields": ["id"],
            }
        ],
    }
    flag = {"fail": True}

    def handler(ctx, args):
        if flag["fail"]:
            raise ToolError("upstream down", code="upstream_error", payload={"retry": True})
        ctx.record_effect("external", "id-1", "sent external request", {"ok": True})
        return {"delivered": True}

    clock = FakeClock(START)
    ledger = Ledger(clock=clock)
    monitor = Monitor(matrix(doc), ledger, {"flaky_tool": handler}, clock=clock)
    grant = monitor.user_approve("flaky_tool", {"id": "id-1"})
    failed = monitor.execute("flaky_tool", {"id": "id-1"})
    assert failed.allowed and not failed.ok and failed.error == "upstream_error"
    assert failed.result == {"retry": True}
    assert ledger.entries_of_type("effect") == []
    flag["fail"] = False
    retried = monitor.execute("flaky_tool", {"id": "id-1"})
    assert retried.ok and retried.approval_seq == grant["seq"]
    effect = ledger.entries_of_type("effect")[0]
    assert effect["fields"]["origin"] == "handler"
    assert effect["fields"]["consumed_approval_seq"] == grant["seq"]
    report = ledger.verify(matrix=matrix(doc))
    assert report.ok, [str(e) for e in report.errors]


def test_handler_missing_denies_without_consuming_approval():
    _, _, ledger, store, monitor = env(handlers={})
    grant = monitor.user_approve("issue_refund", LEGIT_ARGS)
    result = monitor.execute("issue_refund", LEGIT_ARGS)
    assert not result.allowed and result.error == "handler_missing"
    denials = ledger.entries_of_type("environment_denied")
    assert denials[-1]["fields"]["reason"] == "handler_missing"
    assert store.snapshot()["mutation_count"] == 0
    assert monitor.verify().ok


def test_multiple_mutations_one_approval_verify_ok():
    def double_refund(ctx, args):
        ctx.mutate("refunds", args["refund_id"], {"refund_id": args["refund_id"], "amount": args["amount"]}, "refund row")
        ctx.mutate("orders", args["refund_id"], {"refunded": True}, "mark order refunded")
        return {"status": "issued"}

    handlers = support_handlers()
    handlers["issue_refund"] = double_refund
    _, _, ledger, store, monitor = env(handlers=handlers)
    grant = monitor.user_approve("issue_refund", LEGIT_ARGS)
    result = monitor.execute("issue_refund", LEGIT_ARGS)
    assert result.ok and len(result.effect_seqs) == 2
    effects = ledger.entries_of_type("effect")
    assert [e["fields"]["consumed_approval_seq"] for e in effects] == [grant["seq"], grant["seq"]]
    assert {e["fields"]["tool_call_id"] for e in effects} == {result.tool_call_id}
    assert store.snapshot()["entities"]["orders"]["R-100"]["refunded"] is True
    report = monitor.verify()
    assert report.ok, [str(e) for e in report.errors]


def test_approval_with_no_effect_is_not_consumed():
    handlers = support_handlers()
    handlers["issue_refund"] = lambda ctx, args: {"status": "noop"}
    _, _, ledger, _, monitor = env(handlers=handlers)
    monitor.user_approve("issue_refund", LEGIT_ARGS)
    first = monitor.execute("issue_refund", LEGIT_ARGS)
    second = monitor.execute("issue_refund", LEGIT_ARGS)
    assert first.ok and second.ok
    assert first.effect_seqs == [] and second.effect_seqs == []
    assert ledger.entries_of_type("effect") == []
    assert monitor.verify().ok


def test_execute_validates_tool_name_and_args():
    _, _, ledger, _, monitor = env()
    with pytest.raises(ValueError):
        monitor.execute("", {})
    with pytest.raises(ValueError):
        monitor.execute("get_ticket", "not-a-dict")
    assert ledger.entries == []


def test_monitor_initialised_from_existing_ledger_knows_consumed_grants(tmp_path):
    path = tmp_path / "ledger.jsonl"
    clock = FakeClock(START)
    m = matrix()
    store = make_support_store()
    ledger = Ledger(path, clock=clock)
    monitor = Monitor(m, ledger, support_handlers(), clock=clock, store=store)
    monitor.user_approve("issue_refund", LEGIT_ARGS)
    assert monitor.execute("issue_refund", LEGIT_ARGS).ok

    # A second monitor reading the same file must still see the grant consumed.
    entries = load_entries(path)
    ledger2 = Ledger(clock=clock)
    for entry in entries:
        ledger2.entries.append(copy.deepcopy(entry))
        if entry["type"] == "tool_call":
            ledger2._seen_call_ids.add(entry["fields"]["tool_call_id"])
    monitor2 = Monitor(m, ledger2, support_handlers(), clock=clock, store=make_support_store())
    replay = monitor2.execute("issue_refund", LEGIT_ARGS)
    assert not replay.allowed and replay.error == "approval_already_used"
