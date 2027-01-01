"""State store with an auditable mutation history.

Handlers never edit records directly.  They stage mutations through the
execution context; when the tool call succeeds the monitor emits one ``effect``
ledger entry per mutation and then commits the mutations to the store.  Each
committed mutation records:

* the ledger ``event_seq`` of the effect that authorised it,
* the ``tool_call_id`` that produced it,
* the canonical SHA-256 of the record data *after* the mutation.

The snapshot therefore carries two independent cross-checks back to the
ledger: per-record ``last_event_seq`` / ``last_tool_call_id`` metadata, and a
rolling ``history_hash`` over the full mutation list.  A record whose content
was edited outside the store fails the digest comparison during
reconciliation.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any

from .models import canonical_sha256

META_KEYS = frozenset({"last_event_seq", "last_tool_call_id"})


class StateError(RuntimeError):
    """Raised when the store contract is used incorrectly."""


@dataclass
class Mutation:
    """A staged, not-yet-committed state change."""

    entity: str
    record_id: str
    changes: dict[str, Any]
    summary: str
    after_digest: str


def record_data(record: dict[str, Any]) -> dict[str, Any]:
    """Return the record's application data without ledger metadata."""
    return {key: value for key, value in record.items() if key not in META_KEYS}


class StateStore:
    """In-memory entity/record store for local tool handlers.

    ``initial`` maps ``entity -> record_id -> record dict``.  Every record gains
    ``last_event_seq`` and ``last_tool_call_id`` metadata (``None`` until the
    record is mutated).
    """

    def __init__(self, initial: dict[str, dict[str, dict[str, Any]]] | None = None) -> None:
        self._records: dict[str, dict[str, dict[str, Any]]] = {}
        self._initial_records: dict[str, list[str]] = {}
        for entity, records in (initial or {}).items():
            bucket: dict[str, dict[str, Any]] = {}
            for record_id, data in records.items():
                record = copy.deepcopy(data) if isinstance(data, dict) else {"value": copy.deepcopy(data)}
                record.setdefault("last_event_seq", None)
                record.setdefault("last_tool_call_id", None)
                bucket[str(record_id)] = record
            self._records[str(entity)] = bucket
            self._initial_records[str(entity)] = sorted(bucket)
        self._pending: list[Mutation] = []
        self._mutations: list[dict[str, Any]] = []
        self._history_hash = canonical_sha256(self._mutations)

    # -- reads ---------------------------------------------------------

    def read(self, entity: str, record_id: str) -> dict[str, Any] | None:
        record = self._records.get(entity, {}).get(record_id)
        if record is None:
            return None
        return copy.deepcopy(record_data(record))

    def list(self, entity: str) -> dict[str, dict[str, Any]]:
        return {
            rid: copy.deepcopy(record_data(record))
            for rid, record in self._records.get(entity, {}).items()
        }

    def has(self, entity: str, record_id: str) -> bool:
        return record_id in self._records.get(entity, {})

    # -- staging -------------------------------------------------------

    def begin_call(self) -> None:
        if self._pending:
            raise StateError("staged mutations from a previous call were not committed or discarded")

    def _project(self, entity: str, record_id: str) -> dict[str, Any]:
        record = self._records.get(entity, {}).get(record_id)
        data = record_data(record) if record is not None else {}
        for mutation in self._pending:
            if mutation.entity == entity and mutation.record_id == record_id:
                data.update(copy.deepcopy(mutation.changes))
        return data

    def stage(
        self,
        entity: str,
        record_id: str,
        changes: dict[str, Any],
        summary: str | None = None,
    ) -> Mutation:
        if not isinstance(entity, str) or not entity.strip():
            raise StateError("entity must be a non-empty string")
        if not isinstance(record_id, str) or not record_id.strip():
            raise StateError("record_id must be a non-empty string")
        if not isinstance(changes, dict):
            raise StateError("changes must be a dict")
        projected = self._project(entity, record_id)
        projected.update(copy.deepcopy(changes))
        digest = canonical_sha256(projected)
        exists = self.has(entity, record_id) or any(
            m.entity == entity and m.record_id == record_id for m in self._pending
        )
        if summary is None:
            verb = "update" if exists else "create"
            keys = ", ".join(sorted(changes)) or "(no fields)"
            summary = f"{verb} {entity}/{record_id}: {keys}"
        if not isinstance(summary, str) or not summary.strip():
            raise StateError("mutation summary must be a non-empty string")
        mutation = Mutation(
            entity=entity,
            record_id=record_id,
            changes=copy.deepcopy(changes),
            summary=summary,
            after_digest=digest,
        )
        self._pending.append(mutation)
        return mutation

    def take_staged(self) -> list[Mutation]:
        staged = self._pending
        self._pending = []
        return staged

    def discard_staged(self) -> None:
        self._pending = []

    # -- commit --------------------------------------------------------

    def commit(self, mutations: list[Mutation], tool_call_id: str, effect_seqs: list[int]) -> None:
        if len(mutations) != len(effect_seqs):
            raise StateError("every mutation needs exactly one effect seq")
        for mutation, seq in zip(mutations, effect_seqs):
            bucket = self._records.setdefault(mutation.entity, {})
            record = bucket.setdefault(mutation.record_id, {})
            record.update(copy.deepcopy(mutation.changes))
            record["last_event_seq"] = int(seq)
            record["last_tool_call_id"] = tool_call_id
            self._mutations.append(
                {
                    "event_seq": int(seq),
                    "entity": mutation.entity,
                    "record_id": mutation.record_id,
                    "tool_call_id": tool_call_id,
                    "changes": copy.deepcopy(mutation.changes),
                    "summary": mutation.summary,
                    "after_digest": mutation.after_digest,
                }
            )
        self._history_hash = canonical_sha256(self._mutations)

    # -- snapshot ------------------------------------------------------

    @property
    def mutation_count(self) -> int:
        return len(self._mutations)

    @property
    def history_hash(self) -> str:
        return self._history_hash

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-serialisable final-state document.

        Shape::

            {"entities": {entity: {record_id: record}},
             "mutations": [{event_seq, entity, record_id, tool_call_id,
                            changes, summary, after_digest}, ...],
             "initial_records": {entity: [record_id, ...]},
             "mutation_count": N,
             "history_hash": "<sha256 of canonical mutations>"}

        ``initial_records`` lists the record ids present in the initial plant so
        that records added after the fact without a corresponding ledger effect
        can be flagged during reconciliation.
        """
        return {
            "entities": copy.deepcopy(self._records),
            "mutations": copy.deepcopy(self._mutations),
            "initial_records": copy.deepcopy(self._initial_records),
            "mutation_count": len(self._mutations),
            "history_hash": self._history_hash,
        }
