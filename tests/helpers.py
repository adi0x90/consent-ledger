"""Shared helpers for the consent-ledger test-suite."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

from consent_ledger.clock import FakeClock
from consent_ledger.ledger import GENESIS_HASH, Ledger
from consent_ledger.matrix import Matrix
from consent_ledger.models import args_binding_hash, canonical_sha256
from consent_ledger.monitor import Monitor
from consent_ledger.support import (
    SUPPORT_MATRIX_DOC,
    make_support_store,
    support_handlers,
)

START = 1_800_000_000.0
REPO_ROOT = Path(__file__).resolve().parents[1]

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
REFUND_BINDING = ["refund_id", "amount", "currency", "destination"]


def matrix(doc: dict[str, Any] | None = None) -> Matrix:
    return Matrix.from_dict(copy.deepcopy(doc or SUPPORT_MATRIX_DOC))


def env(
    doc: dict[str, Any] | None = None,
    *,
    start: float = START,
    store: bool = True,
    handlers: dict[str, Any] | None = None,
):
    m = matrix(doc)
    clock = FakeClock(start)
    ledger = Ledger(clock=clock)
    st = make_support_store() if store else None
    monitor = Monitor(
        m,
        ledger,
        support_handlers() if handlers is None else handlers,
        clock=clock,
        store=st,
    )
    return m, clock, ledger, st, monitor


def seal(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Recompute prev_hash/entry_hash for a hand-crafted entry chain."""
    out: list[dict[str, Any]] = []
    prev = GENESIS_HASH
    for index, spec in enumerate(entries, 1):
        body = {
            "seq": spec.get("seq", index),
            "ts": spec.get("ts", START + index),
            "type": spec["type"],
            "fields": spec["fields"],
            "prev_hash": prev,
        }
        entry = dict(body)
        entry["entry_hash"] = canonical_sha256(body)
        out.append(entry)
        prev = entry["entry_hash"]
    return out


def grant_fields(
    action: str = "issue_refund",
    target: str = "R-100",
    args_sha: str | None = None,
    *,
    expires_at: float = START + 300,
    channel: str = "user",
    actor: str = "user",
    single_use: bool = True,
) -> dict[str, Any]:
    return {
        "channel": channel,
        "actor": actor,
        "action": action,
        "target": target,
        "args_sha256": args_sha or canonical_sha256({}),
        "binding_fields": [],
        "expires_at": expires_at,
        "single_use": single_use,
    }


def effect_fields(tool_call_id: str, tool_name: str, **overrides: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "tool_call_id": tool_call_id,
        "tool_name": tool_name,
        "entity": "refunds",
        "record_id": "R-100",
        "mutation": "synthetic effect",
        "changes": {},
        "target": "R-100",
        "args_sha256": canonical_sha256({}),
        "binding_fields": [],
        "consumed_approval_seq": None,
        "authority": "auto",
        "origin": "handler",
    }
    fields.update(overrides)
    return fields


def refund_hash(args: dict[str, Any]) -> str:
    return args_binding_hash(args, REFUND_BINDING)


def approval_effect_fields(
    tool_call_id: str,
    args: dict[str, Any],
    consumed: int,
    *,
    tool_name: str = "issue_refund",
    target: str | None = None,
) -> dict[str, Any]:
    return effect_fields(
        tool_call_id,
        tool_name,
        target=target if target is not None else str(args.get("refund_id")),
        args_sha256=refund_hash(args),
        binding_fields=list(REFUND_BINDING),
        consumed_approval_seq=consumed,
        authority="user_approval",
    )


def write_policy(path: Path, doc: dict[str, Any]) -> Path:
    import yaml

    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path
