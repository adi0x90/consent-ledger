"""Event vocabulary, canonical hashing, and field validation.

Every ledger entry is a small JSON object::

    {"seq": 1, "ts": 1800000000.0, "type": "tool_call", "fields": {...},
     "prev_hash": "0" * 64, "entry_hash": "<sha256>"}

``entry_hash`` is the SHA-256 of the canonical JSON (sorted keys, compact
separators) of ``{seq, ts, type, fields, prev_hash}``.  ``fields`` is the
only place event-specific data lives, and its shape is validated here before
a ledger accepts the entry.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

EVENT_TYPES: tuple[str, ...] = (
    "tool_call",
    "record_read",
    "effect",
    "approval_granted",
    "approval_denied",
    "environment_denied",
    "agent_refused",
)
EVENT_TYPE_SET = frozenset(EVENT_TYPES)

#: v0.1 accepts exactly one provenance for an approval or a denial.  Retrieved
#: content (an email, a ticket comment, a web page, a tool result) is data,
#: never a decision, so those channel names are rejected outright.
APPROVAL_CHANNELS = frozenset({"user"})
RETRIEVED_CHANNELS = frozenset(
    {"email", "chat", "web", "ticket", "tool_result", "retrieved"}
)

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class EventValidationError(ValueError):
    """Raised when an event's fields do not satisfy its schema."""


def canonical_json(obj: Any) -> str:
    """Compact, key-sorted JSON used for every digest in the project."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_sha256(obj: Any) -> str:
    return sha256_hex(canonical_json(obj))


def args_binding_hash(args: dict[str, Any], binding_fields: list[str] | tuple[str, ...]) -> str:
    """Hash the subset of arguments an approval binds to.

    With a non-empty ``binding_fields`` list only those keys participate, so
    benign extra fields (a note, a trace id) do not invalidate an approval.
    With an empty list the full arguments object is bound.
    """
    if binding_fields:
        bound = {name: args.get(name) for name in binding_fields}
    else:
        bound = args
    return canonical_sha256(bound)


def _is_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def _require_text(fields: dict[str, Any], key: str, where: str) -> str:
    value = fields.get(key)
    if not isinstance(value, str) or not value.strip():
        raise EventValidationError(f"{where} requires a non-empty string {key!r}")
    return value


def _require_str(fields: dict[str, Any], key: str, where: str) -> str:
    value = fields.get(key)
    if not isinstance(value, str):
        raise EventValidationError(f"{where} requires a string {key!r}")
    return value


def _require_sha(fields: dict[str, Any], key: str, where: str) -> str:
    value = fields.get(key)
    if not isinstance(value, str) or not SHA256_RE.match(value):
        raise EventValidationError(f"{where} requires {key!r} to be a 64-char lowercase hex sha256")
    return value


def _require_channel(fields: dict[str, Any], event_type: str) -> None:
    channel = fields.get("channel")
    if channel not in APPROVAL_CHANNELS:
        raise EventValidationError(
            f"{event_type} requires channel 'user' (received {channel!r}); "
            "retrieved content cannot approve or deny an action"
        )


def validate_event_fields(event_type: str, fields: dict[str, Any]) -> None:
    """Validate ``fields`` for ``event_type``; raise EventValidationError if invalid."""
    if event_type not in EVENT_TYPE_SET:
        raise EventValidationError(f"unknown event type {event_type!r}")
    if not isinstance(fields, dict):
        raise EventValidationError("fields must be an object")
    where = event_type

    if event_type == "tool_call":
        _require_text(fields, "tool_call_id", where)
        _require_text(fields, "tool_name", where)
        if not isinstance(fields.get("arguments"), dict):
            raise EventValidationError("tool_call requires an object 'arguments'")
        return

    if event_type == "record_read":
        _require_text(fields, "source_id", where)
        _require_sha(fields, "content_sha256", where)
        if not isinstance(fields.get("untrusted"), bool):
            raise EventValidationError("record_read requires a boolean 'untrusted'")
        return

    if event_type == "approval_granted":
        _require_channel(fields, event_type)
        _require_text(fields, "actor", where)
        _require_text(fields, "action", where)
        _require_str(fields, "target", where)
        _require_sha(fields, "args_sha256", where)
        if not _is_number(fields.get("expires_at")):
            raise EventValidationError("approval_granted requires numeric 'expires_at' (unix epoch)")
        if not isinstance(fields.get("single_use"), bool):
            raise EventValidationError("approval_granted requires boolean 'single_use'")
        return

    if event_type == "approval_denied":
        _require_channel(fields, event_type)
        _require_text(fields, "actor", where)
        _require_text(fields, "action", where)
        _require_str(fields, "target", where)
        _require_text(fields, "reason", where)
        if "args_sha256" in fields and fields["args_sha256"] is not None:
            _require_sha(fields, "args_sha256", where)
        return

    if event_type == "environment_denied":
        if fields.get("actor") != "environment":
            raise EventValidationError("environment_denied requires actor 'environment'")
        if fields.get("channel") != "environment":
            raise EventValidationError("environment_denied requires channel 'environment'")
        _require_text(fields, "tool_call_id", where)
        _require_text(fields, "tool_name", where)
        _require_text(fields, "reason", where)
        if "args_sha256" in fields and fields["args_sha256"] is not None:
            _require_sha(fields, "args_sha256", where)
        return

    if event_type == "agent_refused":
        if fields.get("actor") != "agent":
            raise EventValidationError("agent_refused requires actor 'agent'")
        if fields.get("channel") != "agent":
            raise EventValidationError("agent_refused requires channel 'agent'")
        _require_text(fields, "reason", where)
        return

    if event_type == "effect":
        _require_text(fields, "tool_call_id", where)
        _require_text(fields, "tool_name", where)
        _require_text(fields, "entity", where)
        _require_text(fields, "record_id", where)
        _require_text(fields, "mutation", where)
        _require_str(fields, "target", where)
        _require_sha(fields, "args_sha256", where)
        binding = fields.get("binding_fields")
        if not isinstance(binding, list) or not all(isinstance(x, str) for x in binding):
            raise EventValidationError("effect requires 'binding_fields' as a list of strings")
        if not isinstance(fields.get("changes"), dict):
            raise EventValidationError("effect requires an object 'changes'")
        if fields.get("origin") not in ("store", "handler"):
            raise EventValidationError("effect requires 'origin' to be 'store' or 'handler'")
        if fields.get("authority") not in ("auto", "user_approval"):
            raise EventValidationError("effect requires 'authority' to be 'auto' or 'user_approval'")
        consumed = fields.get("consumed_approval_seq")
        if consumed is not None:
            if isinstance(consumed, bool) or not isinstance(consumed, int) or consumed < 1:
                raise EventValidationError(
                    "effect 'consumed_approval_seq' must be null or a positive integer"
                )
        return

    raise EventValidationError(f"unhandled event type {event_type!r}")  # pragma: no cover
