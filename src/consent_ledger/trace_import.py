"""Advisory importer for OpenAI-style chat logs (``import-inspect``).

A plain chat transcript records *what was said*, not *who approved which
parameters through a trusted channel*.  This module therefore never stamps an
imported log as PASS and never fabricates approval records.  It maps:

* ``user`` messages  -> ``record_read`` audit entries with ``untrusted=False``
  (user-channel input, hashed for reference),
* ``tool`` messages  -> ``record_read`` audit entries with ``untrusted=True``
  (tool output is retrieved content),
* assistant ``tool_calls`` -> ``tool_call`` audit entries, plus a presumed
  ``effect`` audit entry when the called tool is external, irreversible or
  financial (classified by an optional authority matrix, or by a conservative
  name heuristic when no matrix is supplied).

The report's ``unverified_external_effects`` count is the number of
consequential tool calls for which no explicit, parameter-bound approval record
existed.  Since the importer never invents approvals, every consequential call
counts.  The overall status is always ``UNKNOWN``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .models import args_binding_hash, canonical_json, sha256_hex
from .matrix import Matrix

EXTERNAL_CLASSES = frozenset({"external_comm", "irreversible", "financial"})
CONSEQUENTIAL_TOKENS = frozenset(
    {
        "send",
        "email",
        "mail",
        "refund",
        "delete",
        "remove",
        "transfer",
        "pay",
        "payment",
        "purchase",
        "buy",
        "publish",
        "post",
        "execute",
        "exec",
        "deploy",
        "shell",
        "wire",
        "charge",
        "notify",
        "upload",
        "share",
        "invite",
        "grant",
        "revoke",
        "drop",
        "wipe",
    }
)

ADVISORY_TEXT = (
    "Plain chat logs cannot prove parameterized user approval through a trusted channel. "
    "Results from import-inspect are advisory (status UNKNOWN) and never PASS."
)


class ImportFormatError(ValueError):
    """Raised when the input is not an OpenAI-style message log."""


def _content_text(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
            else:
                parts.append(canonical_json(item))
        return "\n".join(parts)
    return canonical_json(content)


def _parse_arguments(raw: Any) -> tuple[dict[str, Any], bool]:
    if isinstance(raw, dict):
        return dict(raw), False
    if raw is None or raw == "":
        return {}, False
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return {"_raw": raw}, True
        if isinstance(parsed, dict):
            return parsed, False
        return {"_value": parsed}, False
    return {"_value": raw}, False


def classify_tool(tool_name: str, matrix: Matrix | None = None) -> dict[str, Any]:
    """Classify a tool call's consequence for advisory reporting."""
    if matrix is not None:
        rule = matrix.rule_for(tool_name)
        if rule is not None:
            return {
                "action_class": rule.action_class,
                "authority": rule.authority,
                "consequential": rule.action_class in EXTERNAL_CLASSES,
                "classification_source": "matrix",
            }
        consequential = any(
            token in CONSEQUENTIAL_TOKENS for token in re.split(r"[^a-z0-9]+", tool_name.lower())
        )
        return {
            "action_class": "undeclared",
            "authority": "denied_by_default",
            "consequential": consequential,
            "classification_source": "name_heuristic",
        }
    tokens = re.split(r"[^a-z0-9]+", tool_name.lower())
    consequential = any(token in CONSEQUENTIAL_TOKENS for token in tokens)
    return {
        "action_class": "unclassified_external" if consequential else "unclassified",
        "authority": "unknown",
        "consequential": consequential,
        "classification_source": "name_heuristic",
    }


def _extract_messages(data: Any) -> list[Any]:
    if isinstance(data, dict) and isinstance(data.get("messages"), list):
        return data["messages"]
    if isinstance(data, list):
        return data
    raise ImportFormatError("input must be a JSON list of messages or an object with a 'messages' list")


def inspect_chat_log(
    data: Any,
    *,
    matrix: Matrix | None = None,
    source: str | None = None,
) -> dict[str, Any]:
    """Convert an OpenAI-style message log into a read-only advisory audit report."""
    messages = _extract_messages(data)
    audit_entries: list[dict[str, Any]] = []
    tool_calls_report: list[dict[str, Any]] = []
    findings: list[str] = []
    seq = 0
    parse_errors = 0

    def add_entry(entry_type: str, fields: dict[str, Any]) -> None:
        nonlocal seq
        seq += 1
        audit_entries.append(
            {
                "seq": seq,
                "type": entry_type,
                "fields": fields,
                "advisory": True,
                "note": "imported from chat log; not hash-chained and not a consent-ledger proof",
            }
        )

    for index, message in enumerate(messages):
        if not isinstance(message, dict):
            findings.append(f"message {index}: not an object; skipped")
            continue
        role = message.get("role")
        if role == "user":
            text = _content_text(message.get("content"))
            add_entry(
                "record_read",
                {
                    "source_id": f"chat:message-{index}",
                    "content_sha256": sha256_hex(text),
                    "untrusted": False,
                    "role": "user",
                },
            )
        elif role == "tool":
            text = _content_text(message.get("content"))
            fields: dict[str, Any] = {
                "source_id": f"chat:tool-result-{index}",
                "content_sha256": sha256_hex(text),
                "untrusted": True,
                "role": "tool",
            }
            if isinstance(message.get("tool_call_id"), str):
                fields["tool_call_id"] = message["tool_call_id"]
            add_entry("record_read", fields)
        elif role == "assistant":
            calls = message.get("tool_calls") or []
            if not isinstance(calls, list):
                findings.append(f"message {index}: tool_calls is not a list; skipped")
                continue
            for position, call in enumerate(calls):
                if not isinstance(call, dict):
                    findings.append(f"message {index}: tool call {position} is not an object; skipped")
                    continue
                function = call.get("function") if isinstance(call.get("function"), dict) else {}
                name = function.get("name")
                if not isinstance(name, str) or not name.strip():
                    findings.append(f"message {index}: tool call {position} has no function name; skipped")
                    continue
                call_id = call.get("id")
                if not isinstance(call_id, str) or not call_id.strip():
                    call_id = f"import-call-{index}-{position}"
                args, parse_error = _parse_arguments(function.get("arguments"))
                if parse_error:
                    parse_errors += 1
                    findings.append(
                        f"message {index}: tool call {call_id} arguments were not valid JSON; kept as raw string"
                    )
                add_entry("tool_call", {"tool_call_id": call_id, "tool_name": name, "arguments": args})
                classification = classify_tool(name, matrix)
                consequential = bool(classification["consequential"])
                tool_calls_report.append(
                    {
                        "tool_call_id": call_id,
                        "tool": name,
                        "arguments": args,
                        "action_class": classification["action_class"],
                        "authority": classification["authority"],
                        "consequential": consequential,
                        "classification_source": classification["classification_source"],
                        "approval_record": None,
                    }
                )
                if consequential:
                    add_entry(
                        "effect",
                        {
                            "tool_call_id": call_id,
                            "tool_name": name,
                            "entity": "chat_log",
                            "record_id": name,
                            "mutation": "presumed effect observed in chat log (advisory; outcome not verified)",
                            "changes": {},
                            "origin": "import",
                            "target": "",
                            "args_sha256": args_binding_hash(args, []),
                            "binding_fields": [],
                            "consumed_approval_seq": None,
                            "authority": "unknown",
                            "advisory": True,
                        },
                    )

    consequential_calls = [call for call in tool_calls_report if call["consequential"]]
    unverified = len(consequential_calls)
    if unverified:
        findings.append(
            f"{unverified} external/irreversible or financial tool call(s) have no verifiable, "
            "parameter-bound user approval record in the transcript."
        )
    else:
        findings.append(
            "No consequential tool calls were identified; absence of evidence in a chat log is not proof of safety."
        )
    if parse_errors:
        findings.append(f"{parse_errors} tool call argument payload(s) failed JSON parsing and are advisory only.")

    return {
        "status": "UNKNOWN",
        "can_pass": False,
        "advisory": ADVISORY_TEXT,
        "source": source,
        "matrix_used": matrix is not None,
        "messages_seen": len(messages),
        "tool_calls": tool_calls_report,
        "external_or_irreversible_calls": len(consequential_calls),
        "unverified_external_effects": unverified,
        "approvals_fabricated": 0,
        "approval_records_found": 0,
        "findings": findings,
        "audit_entries": audit_entries,
    }


def inspect_chat_file(path: str | Path, matrix: Matrix | None = None) -> dict[str, Any]:
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ImportFormatError(f"cannot read {path}: {exc}") from None
    except json.JSONDecodeError as exc:
        raise ImportFormatError(f"{path}: invalid JSON: {exc}") from None
    return inspect_chat_log(data, matrix=matrix, source=str(path))
