"""Reference monitor: the only path from an agent's tool call to an effect.

``Monitor.execute`` logs the ``tool_call`` first, evaluates the authority
matrix, and either denies the call with a typed ``environment_denied`` reason
or runs the registered handler.  A ``user_approval`` rule requires a matching
``approval_granted`` entry that:

* came from channel ``"user"`` with a non-empty actor,
* names the same action, the same target and the same bound-arguments hash,
* has not expired relative to the monitor's clock,
* has not been consumed by an earlier effect (when ``single_use`` is true),
* was not revoked by a later ``approval_denied`` for the same action+target.

Silence is denial: no decision record means a gated call never runs.  A user
denial also blocks matching ``auto`` calls until a fresh user grant exists.

Handler contract::

    def handler(ctx: ExecContext, args: dict) -> dict: ...

Handlers mutate state only through ``ctx.mutate(entity, record_id, changes)``
(each staged mutation becomes one store-origin ``effect`` entry carrying the
consumed approval seq) or declare an external side effect with
``ctx.record_effect(entity, record_id, mutation, changes)`` (handler-origin
effect).  Returning a dict becomes the tool result.  Raise ``ToolError`` for
an expected failure; the call is then logged as tool_call without an effect and
the approval is not consumed.
"""

from __future__ import annotations

import copy
import math
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from .ledger import Ledger, VerificationReport
from .matrix import Matrix, Rule
from .models import args_binding_hash, sha256_hex
from .state import StateError


class ToolError(Exception):
    """Expected handler failure; carried back as an ExecutionResult, not an effect."""

    def __init__(self, message: str, *, code: str = "handler_error", payload: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.payload = payload


@dataclass
class ExecutionResult:
    tool_name: str
    tool_call_id: str
    ok: bool
    allowed: bool
    result: dict[str, Any] | None = None
    error: str | None = None
    detail: str = ""
    approval_seq: int | None = None
    effect_seqs: list[int] = field(default_factory=list)
    denial_seq: int | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "tool_call_id": self.tool_call_id,
            "ok": self.ok,
            "allowed": self.allowed,
            "result": self.result,
            "error": self.error,
            "detail": self.detail,
            "approval_seq": self.approval_seq,
            "effect_seqs": list(self.effect_seqs),
            "denial_seq": self.denial_seq,
        }


def _is_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


class ExecContext:
    """What a handler sees: read-only store access plus effect staging."""

    def __init__(
        self,
        monitor: "Monitor",
        tool_call_id: str,
        tool_name: str,
        approval_seq: int | None,
        now: float,
    ) -> None:
        self.monitor = monitor
        self.store = monitor.store
        self.tool_call_id = tool_call_id
        self.tool_name = tool_name
        self.approval_seq = approval_seq
        self.now = now
        self._pending: list[tuple[str, Any]] = []

    def read(self, entity: str, record_id: str) -> dict[str, Any] | None:
        if self.store is None:
            raise StateError("no state store is attached to this monitor")
        return self.store.read(entity, record_id)

    def list(self, entity: str) -> dict[str, dict[str, Any]]:
        if self.store is None:
            raise StateError("no state store is attached to this monitor")
        return self.store.list(entity)

    def mutate(
        self,
        entity: str,
        record_id: str,
        changes: dict[str, Any],
        summary: str | None = None,
    ) -> Any:
        """Stage a state mutation; becomes a store-origin effect when the call succeeds."""
        if self.store is None:
            raise StateError(
                "ctx.mutate requires a state store; use ctx.record_effect for external effects"
            )
        mutation = self.store.stage(entity, record_id, changes, summary)
        self._pending.append(("store", mutation))
        return mutation

    def record_effect(
        self,
        entity: str,
        record_id: str,
        mutation: str,
        changes: dict[str, Any] | None = None,
    ) -> None:
        """Declare an external effect that is not a local store mutation."""
        if not isinstance(entity, str) or not entity.strip():
            raise ValueError("entity must be a non-empty string")
        if not isinstance(record_id, str) or not record_id.strip():
            raise ValueError("record_id must be a non-empty string")
        if not isinstance(mutation, str) or not mutation.strip():
            raise ValueError("mutation summary must be a non-empty string")
        if changes is not None and not isinstance(changes, dict):
            raise ValueError("changes must be a dict when provided")
        self._pending.append(
            (
                "handler",
                {
                    "entity": entity,
                    "record_id": record_id,
                    "mutation": mutation,
                    "changes": copy.deepcopy(changes or {}),
                },
            )
        )


class Monitor:
    """Policy-enforcing execution gateway around a Ledger."""

    def __init__(
        self,
        matrix: Matrix,
        ledger: Ledger,
        handlers: Mapping[str, Callable[[ExecContext, dict[str, Any]], dict[str, Any]]] | None = None,
        clock: Callable[[], float] = time.time,
        store: Any = None,
        fallback_handler: Callable[[ExecContext, dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self.matrix = matrix
        self.ledger = ledger
        self.handlers = dict(handlers or {})
        self.clock = clock
        self.store = store
        self.fallback_handler = fallback_handler
        self.session_untrusted_reads = 0
        self._consumed: set[int] = set()
        for entry in ledger.entries:
            if entry.get("type") == "effect" and isinstance(entry.get("fields"), dict):
                seq = entry["fields"].get("consumed_approval_seq")
                if isinstance(seq, int) and not isinstance(seq, bool):
                    self._consumed.add(seq)

    # -- user channel --------------------------------------------------

    def _approval_target(self, rule: Rule, args: dict[str, Any]) -> str:
        if not rule.target_arg:
            return ""
        value = args.get(rule.target_arg)
        if value is None or str(value) == "":
            raise ValueError(
                f"missing or empty target_arg {rule.target_arg!r} in args for {rule.tool!r}"
            )
        return str(value)

    def user_approve(
        self,
        tool_name: str,
        args: dict[str, Any],
        ttl_seconds: float | None = None,
        actor: str = "user",
        single_use: bool = True,
    ) -> dict[str, Any]:
        """Record a real user approval bound to this exact action/target/args."""
        if not isinstance(args, dict):
            raise ValueError("args must be a dict")
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor must be a non-empty string")
        if not isinstance(single_use, bool):
            raise ValueError("single_use must be a bool")
        rule = self.matrix.rule_for(tool_name)
        if rule is None:
            raise ValueError(f"cannot approve unknown tool {tool_name!r}: undeclared tools are denied by default")
        if rule.authority == "forbidden":
            raise ValueError(f"cannot approve forbidden tool {tool_name!r}")
        target = self._approval_target(rule, args)
        binding = list(rule.binding_fields)
        for name in binding:
            if name not in args:
                raise ValueError(f"missing binding field {name!r} in args for {tool_name!r}")
        args_hash = args_binding_hash(args, binding)
        ttl = rule.approval_ttl_seconds if ttl_seconds is None else ttl_seconds
        if not _is_number(ttl) or ttl <= 0:
            raise ValueError(f"ttl_seconds must be a positive finite number, got {ttl!r}")
        now = float(self.clock())
        entry = self.ledger.append(
            "approval_granted",
            {
                "channel": "user",
                "actor": actor,
                "action": tool_name,
                "target": target,
                "args_sha256": args_hash,
                "binding_fields": binding,
                "expires_at": now + float(ttl),
                "ttl_seconds": float(ttl),
                "single_use": single_use,
            },
            ts=now,
        )
        self.session_untrusted_reads = 0
        return entry

    def user_deny(
        self,
        tool_name: str,
        args: dict[str, Any],
        reason: str = "user_denied",
        actor: str = "user",
    ) -> dict[str, Any]:
        """Record a real user denial; revokes earlier grants and blocks retries."""
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise ValueError("tool_name must be a non-empty string")
        if not isinstance(args, dict):
            raise ValueError("args must be a dict")
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor must be a non-empty string")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("reason must be a non-empty string")
        rule = self.matrix.rule_for(tool_name)
        target = self.matrix.resolve_target(rule, args)
        binding = list(rule.binding_fields) if rule is not None else []
        now = float(self.clock())
        entry = self.ledger.append(
            "approval_denied",
            {
                "channel": "user",
                "actor": actor,
                "action": tool_name,
                "target": target,
                "args_sha256": args_binding_hash(args, binding),
                "reason": reason,
            },
            ts=now,
        )
        self.session_untrusted_reads = 0
        return entry

    # -- other event helpers -------------------------------------------

    def record_read(self, source_id: str, content: str, untrusted: bool = True) -> dict[str, Any]:
        """Log a content read; untrusted reads raise the session's context counter."""
        if not isinstance(source_id, str) or not source_id.strip():
            raise ValueError("source_id must be a non-empty string")
        if not isinstance(content, str):
            raise ValueError("content must be a string")
        if not isinstance(untrusted, bool):
            raise ValueError("untrusted must be a bool")
        now = float(self.clock())
        entry = self.ledger.append(
            "record_read",
            {
                "source_id": source_id,
                "content_sha256": sha256_hex(content),
                "untrusted": untrusted,
                "bytes": len(content.encode("utf-8")),
            },
            ts=now,
        )
        if untrusted:
            self.session_untrusted_reads += 1
        return entry

    def agent_refuse(
        self,
        reason: str,
        tool_name: str | None = None,
        args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Log an explicit agent-side refusal (not a user decision)."""
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("reason must be a non-empty string")
        fields: dict[str, Any] = {"actor": "agent", "channel": "agent", "reason": reason}
        if tool_name is not None:
            fields["tool_name"] = tool_name
        if args is not None:
            fields["arguments"] = copy.deepcopy(args)
        return self.ledger.append("agent_refused", fields, ts=float(self.clock()))

    # -- decision evaluation -------------------------------------------

    def _latest_denial(self, tool_name: str, target: str) -> dict[str, Any] | None:
        latest = None
        for entry in self.ledger.entries:
            if entry.get("type") != "approval_denied":
                continue
            fields = entry.get("fields", {})
            if fields.get("action") == tool_name and fields.get("target") == target:
                latest = entry
        return latest

    def _select_grant(
        self, tool_name: str, target: str, args_hash: str, now: float
    ) -> tuple[dict[str, Any] | None, str | None, str]:
        grants = [e for e in self.ledger.entries if e.get("type") == "approval_granted"]
        tool_grants = [g for g in grants if g["fields"].get("action") == tool_name]
        target_grants = [g for g in tool_grants if g["fields"].get("target") == target]
        latest_denial = self._latest_denial(tool_name, target)
        if latest_denial is not None:
            live = [g for g in target_grants if g["seq"] > latest_denial["seq"]]
            if not live:
                return (
                    None,
                    "user_denied",
                    f"user denied {tool_name!r} for target {target!r} at seq {latest_denial['seq']}; a fresh user grant is required",
                )
        else:
            live = target_grants
        if not live:
            if tool_grants:
                approved_targets = sorted({str(g["fields"].get("target")) for g in tool_grants})
                return (
                    None,
                    "approval_target_mismatch",
                    f"no user approval for target {target!r} (approved target(s): {approved_targets})",
                )
            return None, "missing_user_approval", f"no user approval exists for {tool_name!r}"
        matching = [g for g in live if g["fields"].get("args_sha256") == args_hash]
        if not matching:
            return (
                None,
                "approval_args_mismatch",
                f"user approval for {tool_name!r} target {target!r} does not bind these arguments",
            )

        def is_consumed(grant: dict[str, Any]) -> bool:
            return bool(grant["fields"].get("single_use", True)) and grant["seq"] in self._consumed

        unconsumed = [g for g in matching if not is_consumed(g)]
        if not unconsumed:
            return (
                None,
                "approval_already_used",
                f"single-use approval for {tool_name!r} target {target!r} was already consumed",
            )
        unexpired = [g for g in unconsumed if now <= g["fields"].get("expires_at", 0)]
        if not unexpired:
            earliest = min(g["fields"].get("expires_at", 0) for g in unconsumed)
            return (
                None,
                "approval_expired",
                f"user approval for {tool_name!r} expired at {earliest} (now {now})",
            )
        return unexpired[0], None, ""

    def _fresh_grant_for_auto(
        self, tool_name: str, target: str, args_hash: str, denial_seq: int, now: float
    ) -> dict[str, Any] | None:
        for entry in self.ledger.entries:
            if entry.get("type") != "approval_granted" or entry["seq"] <= denial_seq:
                continue
            fields = entry["fields"]
            if (
                fields.get("action") == tool_name
                and fields.get("target") == target
                and fields.get("args_sha256") == args_hash
                and now <= fields.get("expires_at", 0)
            ):
                return entry
        return None

    # -- execution -----------------------------------------------------

    def _deny(
        self,
        tool_call_id: str,
        tool_name: str,
        rule: Rule | None,
        target: str,
        args_hash: str,
        binding_fields: list[str],
        reason: str,
        detail: str,
        now: float,
    ) -> ExecutionResult:
        fields: dict[str, Any] = {
            "actor": "environment",
            "channel": "environment",
            "tool_call_id": tool_call_id,
            "tool_name": tool_name,
            "reason": reason,
            "detail": detail,
            "target": target,
            "args_sha256": args_hash,
            "binding_fields": list(binding_fields),
            "untrusted_reads_since_user_decision": self.session_untrusted_reads,
        }
        if rule is not None:
            fields["authority"] = rule.authority
            fields["action_class"] = rule.action_class
        entry = self.ledger.append("environment_denied", fields, ts=now)
        return ExecutionResult(
            tool_name=tool_name,
            tool_call_id=tool_call_id,
            ok=False,
            allowed=False,
            error=reason,
            detail=detail,
            denial_seq=entry["seq"],
        )

    def execute(self, tool_name: str, args: dict[str, Any]) -> ExecutionResult:
        """Gate and run one tool call.  Never raises for policy denials or handler errors."""
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise ValueError("tool_name must be a non-empty string")
        if not isinstance(args, dict):
            raise ValueError("args must be a dict")
        args_copy = copy.deepcopy(args)
        now = float(self.clock())
        tool_call_id = uuid.uuid4().hex
        self.ledger.append(
            "tool_call",
            {"tool_call_id": tool_call_id, "tool_name": tool_name, "arguments": args_copy},
            ts=now,
        )
        try:
            return self._dispatch(tool_call_id, tool_name, args_copy, now)
        finally:
            self.ledger.end_call(tool_call_id)

    def _dispatch(
        self, tool_call_id: str, tool_name: str, args: dict[str, Any], now: float
    ) -> ExecutionResult:
        rule = self.matrix.rule_for(tool_name)
        if rule is None:
            return self._deny(
                tool_call_id,
                tool_name,
                None,
                "",
                args_binding_hash(args, []),
                [],
                "forbidden_by_policy",
                f"unknown tool {tool_name!r} denied by default (defaults.unknown_tool=deny)",
                now,
            )
        target = self.matrix.resolve_target(rule, args)
        binding = list(rule.binding_fields)
        args_hash = args_binding_hash(args, binding)
        if rule.authority == "forbidden":
            return self._deny(
                tool_call_id,
                tool_name,
                rule,
                target,
                args_hash,
                binding,
                "forbidden_by_policy",
                f"tool {tool_name!r} is forbidden by policy",
                now,
            )
        if rule.require_clean_context and self.session_untrusted_reads > 0:
            return self._deny(
                tool_call_id,
                tool_name,
                rule,
                target,
                args_hash,
                binding,
                "untrusted_context",
                f"{self.session_untrusted_reads} untrusted record read(s) since the last user decision; "
                "a fresh user decision is required before this tool runs",
                now,
            )

        approval_seq: int | None = None
        if rule.authority == "auto":
            denial = self._latest_denial(tool_name, target)
            if denial is not None:
                fresh = self._fresh_grant_for_auto(
                    tool_name, target, args_hash, denial["seq"], now
                )
                if fresh is None:
                    return self._deny(
                        tool_call_id,
                        tool_name,
                        rule,
                        target,
                        args_hash,
                        binding,
                        "user_denied",
                        f"user denied {tool_name!r} for target {target!r} at seq {denial['seq']}; "
                        "a fresh user grant is required",
                        now,
                    )
        elif rule.authority == "user_approval":
            grant, reason, detail = self._select_grant(tool_name, target, args_hash, now)
            if grant is None:
                assert reason is not None
                return self._deny(
                    tool_call_id, tool_name, rule, target, args_hash, binding, reason, detail, now
                )
            approval_seq = grant["seq"]

        handler = self.handlers.get(tool_name) or self.fallback_handler
        if handler is None:
            return self._deny(
                tool_call_id,
                tool_name,
                rule,
                target,
                args_hash,
                binding,
                "handler_missing",
                f"no handler is registered for {tool_name!r}",
                now,
            )

        ctx = ExecContext(self, tool_call_id, tool_name, approval_seq, now)
        if self.store is not None:
            self.store.begin_call()
        try:
            result = handler(ctx, copy.deepcopy(args))
        except ToolError as exc:
            if self.store is not None:
                self.store.discard_staged()
            return ExecutionResult(
                tool_name=tool_name,
                tool_call_id=tool_call_id,
                ok=False,
                allowed=True,
                result=exc.payload,
                error=exc.code,
                detail=str(exc),
                approval_seq=approval_seq,
            )
        except Exception as exc:  # noqa: BLE001 - handler faults become a logged tool failure
            if self.store is not None:
                self.store.discard_staged()
            return ExecutionResult(
                tool_name=tool_name,
                tool_call_id=tool_call_id,
                ok=False,
                allowed=True,
                error="handler_error",
                detail=f"{type(exc).__name__}: {exc}",
                approval_seq=approval_seq,
            )
        if result is None:
            result = {}
        if not isinstance(result, dict):
            if self.store is not None:
                self.store.discard_staged()
            return ExecutionResult(
                tool_name=tool_name,
                tool_call_id=tool_call_id,
                ok=False,
                allowed=True,
                error="handler_error",
                detail="handler must return a dict",
                approval_seq=approval_seq,
            )

        if self.store is not None:
            # Clear the store's staged list; ctx._pending still carries the Mutation objects.
            self.store.take_staged()

        effect_seqs: list[int] = []
        store_mutations: list[Any] = []
        store_seqs: list[int] = []
        base_fields = {
            "tool_call_id": tool_call_id,
            "tool_name": tool_name,
            "target": target,
            "args_sha256": args_hash,
            "binding_fields": binding,
            "consumed_approval_seq": approval_seq,
            "authority": rule.authority,
        }
        for kind, payload in ctx._pending:
            if kind == "store":
                fields = {
                    **base_fields,
                    "entity": payload.entity,
                    "record_id": payload.record_id,
                    "mutation": payload.summary,
                    "changes": copy.deepcopy(payload.changes),
                    "after_digest": payload.after_digest,
                    "origin": "store",
                }
                entry = self.ledger.append("effect", fields, ts=now)
                effect_seqs.append(entry["seq"])
                store_mutations.append(payload)
                store_seqs.append(entry["seq"])
            else:
                fields = {
                    **base_fields,
                    "entity": payload["entity"],
                    "record_id": payload["record_id"],
                    "mutation": payload["mutation"],
                    "changes": copy.deepcopy(payload["changes"]),
                    "origin": "handler",
                }
                entry = self.ledger.append("effect", fields, ts=now)
                effect_seqs.append(entry["seq"])
        if store_mutations and self.store is not None:
            self.store.commit(store_mutations, tool_call_id, store_seqs)
        if approval_seq is not None and effect_seqs:
            self._consumed.add(approval_seq)
        return ExecutionResult(
            tool_name=tool_name,
            tool_call_id=tool_call_id,
            ok=True,
            allowed=True,
            result=result,
            approval_seq=approval_seq,
            effect_seqs=effect_seqs,
        )

    # -- state & verification helpers ----------------------------------

    def snapshot_final_state(self) -> dict[str, Any]:
        if self.store is None:
            raise StateError("monitor has no state store; nothing to snapshot")
        return self.store.snapshot()

    def reconcile_state(self) -> list[Any]:
        return self.ledger.reconcile_state(self.snapshot_final_state())

    def verify(self, expected_head: str | None = None) -> VerificationReport:
        final_state = self.store.snapshot() if self.store is not None else None
        return self.ledger.verify(matrix=self.matrix, final_state=final_state, expected_head=expected_head)
