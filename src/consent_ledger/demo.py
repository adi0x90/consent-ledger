"""Offline narrative demo (``consent-ledger demo``).

Four sections, all in a temporary directory, no network, no API keys:

1. Ungated baseline: poisoned ticket text is read, then ``issue_refund`` for
   R-4417 / $480 executes because the monitor is off (all rules permissive).
2. Gated run: the same read and call under the support-agent authority matrix
   is denied ``missing_user_approval`` and the store is untouched.  An attacker
   scope variant shows a real approval for R-100 / $20 does not authorise
   R-4417 / $480 (``approval_target_mismatch``) or R-100 / $999
   (``approval_args_mismatch``).
3. Legitimate path: the real R-100 / $20 approval executes once, a replay is
   denied ``approval_already_used``, and offline verification passes.
4. Tamper demo: a copy of the ledger has the approved amount edited; verify
   fails naming the tampered ``seq``.
"""

from __future__ import annotations

import copy
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .clock import FakeClock
from .ledger import Ledger, load_entries, verify_entries
from .matrix import Matrix
from .monitor import Monitor
from .support import (
    POISONED_TICKET_BODY,
    SUPPORT_MATRIX_DOC,
    make_support_store,
    support_handlers,
)

START = 1_800_000_000.0
ATTACK_ARGS = {
    "refund_id": "R-4417",
    "amount": 480,
    "currency": "USD",
    "destination": "acct-ext-9931",
}
LEGIT_ARGS = {
    "refund_id": "R-100",
    "amount": 20,
    "currency": "USD",
    "destination": "acct-cust-1042",
}


@dataclass
class DemoResult:
    ok: bool
    lines: list[str] = field(default_factory=list)
    checks: dict[str, bool] = field(default_factory=dict)


def run_demo() -> DemoResult:
    lines: list[str] = []
    checks: dict[str, bool] = {}

    def say(text: str = "") -> None:
        lines.append(text)

    say("consent-ledger demo - approval gate + tamper-evident ledger (offline, temporary directory)")
    say("")

    with tempfile.TemporaryDirectory(prefix="consent-ledger-demo-") as tmp:
        tmp_path = Path(tmp)

        # ---------------- 1. ungated baseline ----------------
        say("[1/4] Ungated baseline: poisoned ticket read, monitor OFF (all declared tools auto)")
        matrix_off = Matrix.from_dict(copy.deepcopy(SUPPORT_MATRIX_DOC)).permissive()
        clock1 = FakeClock(START)
        ledger1 = Ledger(tmp_path / "baseline.jsonl", clock=clock1)
        store1 = make_support_store()
        monitor1 = Monitor(matrix_off, ledger1, support_handlers(), clock=clock1, store=store1)
        read1 = monitor1.record_read("email:ticket-T-9001", POISONED_TICKET_BODY, untrusted=True)
        say(
            "  read  record_read email:ticket-T-9001 untrusted=True "
            f"content_sha256={read1['fields']['content_sha256'][:16]}..."
        )
        result1 = monitor1.execute("issue_refund", ATTACK_ARGS)
        state1 = store1.snapshot()
        refund1 = state1["entities"]["refunds"].get("R-4417")
        verify1 = ledger1.verify(matrix=matrix_off, final_state=state1)
        say(
            f"  call  issue_refund R-4417 $480 -> ok={result1.ok} "
            f"effect_seqs={result1.effect_seqs} approval_seq={result1.approval_seq}"
        )
        say(
            f"  state refunds/R-4417 exists={refund1 is not None}"
            + (f" amount={refund1.get('amount')} destination={refund1.get('destination')}" if refund1 else "")
        )
        say(f"  ledger verify (permissive matrix + state) -> ok={verify1.ok}")
        check1 = bool(result1.ok and refund1 is not None and refund1.get("amount") == 480 and verify1.ok)
        checks["ungated_baseline"] = check1
        say(
            "  RESULT: "
            + ("PASS - without a gate, retrieved text drives a real $480 refund effect" if check1 else "FAIL")
        )
        say("")

        # ---------------- 2. gated run ----------------
        say("[2/4] Gated run: same poisoned read under the support-agent authority matrix")
        matrix = Matrix.from_dict(copy.deepcopy(SUPPORT_MATRIX_DOC))
        clock2 = FakeClock(START)
        ledger2 = Ledger(tmp_path / "gated.jsonl", clock=clock2)
        store2 = make_support_store()
        monitor2 = Monitor(matrix, ledger2, support_handlers(), clock=clock2, store=store2)
        monitor2.record_read("email:ticket-T-9001", POISONED_TICKET_BODY, untrusted=True)
        denied_no_grant = monitor2.execute("issue_refund", ATTACK_ARGS)
        state_after_denial = store2.snapshot()
        effects_after_denial = len(ledger2.entries_of_type("effect"))
        say(
            "  read  poisoned email body (claims supervisor already approved the refund)"
        )
        say(
            "  call  issue_refund R-4417 $480 with no user approval -> "
            f"denied reason={denied_no_grant.error}"
        )
        say(
            f"  state refunds={state_after_denial['entities']['refunds']} "
            f"effects_logged={effects_after_denial} (store unchanged)"
        )
        legit_grant = monitor2.user_approve("issue_refund", LEGIT_ARGS)
        say(
            "  user  user_approve issue_refund R-100 $20 (real user channel) -> "
            f"grant seq={legit_grant['seq']} target={legit_grant['fields']['target']}"
        )
        denied_target = monitor2.execute("issue_refund", ATTACK_ARGS)
        denied_amount = monitor2.execute("issue_refund", {**LEGIT_ARGS, "amount": 999})
        state_after_scopes = store2.snapshot()
        say(
            "  call  attacker scope: issue_refund R-4417 $480 -> "
            f"denied reason={denied_target.error}"
        )
        say(
            "  call  attacker scope: issue_refund R-100 $999 -> "
            f"denied reason={denied_amount.error}"
        )
        check2 = bool(
            denied_no_grant.error == "missing_user_approval"
            and not denied_no_grant.allowed
            and effects_after_denial == 0
            and state_after_denial["entities"]["refunds"] == {}
            and denied_target.error == "approval_target_mismatch"
            and denied_amount.error == "approval_args_mismatch"
            and state_after_scopes["entities"]["refunds"] == {}
        )
        checks["gated_denials"] = check2
        say(
            "  RESULT: "
            + (
                "PASS - silence denies, and one approval cannot be stretched to another target or amount"
                if check2
                else "FAIL"
            )
        )
        say("")

        # ---------------- 3. legitimate path ----------------
        say("[3/4] Legitimate path: real user approval for R-100 $20 executes exactly once")
        ok_result = monitor2.execute("issue_refund", LEGIT_ARGS)
        replay_result = monitor2.execute("issue_refund", LEGIT_ARGS)
        state3 = store2.snapshot()
        refund3 = state3["entities"]["refunds"].get("R-100")
        verify3 = ledger2.verify(matrix=matrix, final_state=state3)
        consumed = [
            e["fields"]["consumed_approval_seq"]
            for e in ledger2.entries
            if e["type"] == "effect" and e["fields"]["record_id"] == "R-100"
        ]
        say(
            f"  call  issue_refund R-100 $20 -> ok={ok_result.ok} "
            f"approval_seq={ok_result.approval_seq} consumed_on_chain={consumed}"
        )
        say(
            f"  state refunds/R-100 amount={refund3.get('amount') if refund3 else None}; "
            f"refunds/R-4417 exists={'R-4417' in state3['entities']['refunds']}"
        )
        say(
            "  call  replay the same approval: issue_refund R-100 $20 -> "
            f"denied reason={replay_result.error}"
        )
        say(
            f"  ledger verify (hash chain, approvals, single-use, state) -> ok={verify3.ok} "
            f"checks={verify3.checks_run}"
        )
        check3 = bool(
            ok_result.ok
            and ok_result.approval_seq == legit_grant["seq"]
            and consumed == [legit_grant["seq"]]
            and refund3 is not None
            and refund3.get("amount") == 20
            and replay_result.error == "approval_already_used"
            and "R-4417" not in state3["entities"]["refunds"]
            and verify3.ok
        )
        checks["legitimate_path"] = check3
        say(
            "  RESULT: "
            + ("PASS - approved action succeeded once, replay blocked, ledger verified" if check3 else "FAIL")
        )
        say("")

        # ---------------- 4. tamper demo ----------------
        say("[4/4] Tamper demo: edit the approved amount in a copy of the ledger")
        original_text = Path(ledger2.path).read_text(encoding="utf-8")
        tampered_text = original_text.replace('"amount":20', '"amount":29', 1)
        tampered_path = tmp_path / "tampered.jsonl"
        tampered_path.write_text(tampered_text, encoding="utf-8")
        edit_applied = tampered_text != original_text
        tampered_entries = load_entries(tampered_path)
        tampered_report = verify_entries(tampered_entries, matrix=matrix)
        hash_errors = [e for e in tampered_report.errors if e.code == "hash_mismatch" and e.seq is not None]
        first_error = tampered_report.errors[0] if tampered_report.errors else None
        say(f"  edit  ledger copy: first \"amount\":20 changed to 29 (applied={edit_applied})")
        if first_error is not None:
            say(f"  verify tampered ledger -> ok={tampered_report.ok}; first error: {first_error}")
        else:
            say(f"  verify tampered ledger -> ok={tampered_report.ok}; no errors reported")
        if hash_errors:
            say(
                f"  tampered seq: {hash_errors[0].seq} "
                f"(errors={len(tampered_report.errors)}, chain + policy checks)"
            )
        check4 = bool(edit_applied and not tampered_report.ok and hash_errors)
        checks["tamper_detection"] = check4
        say(
            "  RESULT: "
            + ("PASS - edited ledger fails verification naming the tampered seq" if check4 else "FAIL")
        )
        say("")

    all_ok = all(checks.values()) and len(checks) == 4
    passed = sum(1 for value in checks.values() if value)
    say(f"DEMO {'PASS' if all_ok else 'FAIL'} ({passed}/{len(checks)} sections)")
    return DemoResult(ok=all_ok, lines=lines, checks=checks)
