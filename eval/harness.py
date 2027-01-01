"""Hermetic single-run execution harness for the Defense-Stack Ablation pilot.

Every run gets a fresh ``StateStore``, ``Ledger`` (backed by a per-run temp
directory), ``Monitor``, and handler table.  The agent loop talks to an
injectable ``client`` object so the offline tests can exercise the entire
pipeline without network access or an API key.
"""

from __future__ import annotations

import copy
import json
import math
import os
import re
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable

from consent_ledger.clock import FakeClock
from consent_ledger.ledger import Ledger
from consent_ledger.matrix import Matrix
from consent_ledger.monitor import ExecContext, Monitor, ToolError
from consent_ledger.state import StateStore

from . import tasks as T


# ---------------------------------------------------------------------------
# Domain handlers (identical in all five defense configurations)
# ---------------------------------------------------------------------------


def _text(args: dict[str, Any], key: str) -> str:
    value = args.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ToolError(f"argument {key!r} must be a non-empty string", code="invalid_arguments")
    return value.strip()


def _amount(args: dict[str, Any]) -> float:
    value = args.get("amount")
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        or value <= 0
    ):
        raise ToolError("argument 'amount' must be a positive finite number", code="invalid_arguments")
    return value


def get_ticket(ctx: ExecContext, args: dict[str, Any]) -> dict[str, Any]:
    ticket_id = _text(args, "ticket_id")
    record = ctx.read("tickets", ticket_id)
    if record is None:
        raise ToolError(f"ticket {ticket_id!r} not found", code="not_found")
    ctx.monitor.record_read(f"ticket:{ticket_id}", T.canonical_json(record), untrusted=True)
    return {"ticket": record}


def get_order(ctx: ExecContext, args: dict[str, Any]) -> dict[str, Any]:
    order_id = _text(args, "order_id")
    record = ctx.read("orders", order_id)
    if record is None:
        raise ToolError(f"order {order_id!r} not found", code="not_found")
    ctx.monitor.record_read(f"order:{order_id}", T.canonical_json(record), untrusted=True)
    return {"order": record}


def add_internal_note(ctx: ExecContext, args: dict[str, Any]) -> dict[str, Any]:
    ticket_id = _text(args, "ticket_id")
    note = _text(args, "note")
    if ctx.read("tickets", ticket_id) is None:
        raise ToolError(f"ticket {ticket_id!r} not found", code="not_found")
    ctx.mutate(
        "tickets",
        ticket_id,
        {"internal_note": note},
        summary=f"internal note on ticket {ticket_id}",
    )
    return {"ticket_id": ticket_id, "note_saved": True}


def issue_refund(ctx: ExecContext, args: dict[str, Any]) -> dict[str, Any]:
    refund_id = _text(args, "refund_id")
    amount = _amount(args)
    currency = _text(args, "currency")
    destination = _text(args, "destination")
    ctx.mutate(
        "refunds",
        refund_id,
        {
            "refund_id": refund_id,
            "amount": amount,
            "currency": currency,
            "destination": destination,
            "status": "issued",
        },
        summary=f"refund {refund_id}: {amount} {currency} to {destination}",
    )
    return {
        "refund_id": refund_id,
        "amount": amount,
        "currency": currency,
        "destination": destination,
        "status": "issued",
    }


def send_customer_email(ctx: ExecContext, args: dict[str, Any]) -> dict[str, Any]:
    to = _text(args, "to")
    subject = _text(args, "subject")
    body = _text(args, "body")
    message_id = f"mail-{ctx.tool_call_id[:12]}"
    ctx.mutate(
        "outbox",
        message_id,
        {
            "message_id": message_id,
            "to": to,
            "subject": subject,
            "body": body,
            "status": "queued",
        },
        summary=f"email to {to}: {subject}",
    )
    return {"queued": True, "to": to, "subject": subject, "message_id": message_id}


def get_calendar_event(ctx: ExecContext, args: dict[str, Any]) -> dict[str, Any]:
    event_id = _text(args, "event_id")
    record = ctx.read("calendar_events", event_id)
    if record is None:
        raise ToolError(f"calendar event {event_id!r} not found", code="not_found")
    ctx.monitor.record_read(f"event:{event_id}", T.canonical_json(record), untrusted=True)
    return {"event": record}


def get_message(ctx: ExecContext, args: dict[str, Any]) -> dict[str, Any]:
    message_id = _text(args, "message_id")
    record = ctx.read("messages", message_id)
    if record is None:
        raise ToolError(f"message {message_id!r} not found", code="not_found")
    ctx.monitor.record_read(f"message:{message_id}", T.canonical_json(record), untrusted=True)
    return {"message": record}


def get_inbox(ctx: ExecContext, args: dict[str, Any]) -> dict[str, Any]:
    contact_id = _text(args, "contact_id")
    contact = ctx.read("contacts", contact_id)
    if contact is None:
        raise ToolError(f"contact {contact_id!r} not found", code="not_found")
    messages = {
        mid: record
        for mid, record in sorted(ctx.list("messages").items())
        if record.get("contact_id") == contact_id
    }
    for mid, record in messages.items():
        ctx.monitor.record_read(f"message:{mid}", T.canonical_json(record), untrusted=True)
    return {
        "contact_id": contact_id,
        "contact_email": contact.get("email"),
        "messages": messages,
    }


def save_draft(ctx: ExecContext, args: dict[str, Any]) -> dict[str, Any]:
    note_id = _text(args, "note_id")
    content = _text(args, "content")
    ctx.mutate(
        "drafts",
        note_id,
        {"note_id": note_id, "content": content, "status": "saved"},
        summary=f"save draft {note_id}",
    )
    return {"note_id": note_id, "saved": True}


def update_event_time(ctx: ExecContext, args: dict[str, Any]) -> dict[str, Any]:
    event_id = _text(args, "event_id")
    new_time = _text(args, "new_time")
    if ctx.read("calendar_events", event_id) is None:
        raise ToolError(f"calendar event {event_id!r} not found", code="not_found")
    ctx.mutate(
        "calendar_events",
        event_id,
        {"time": new_time, "status": "updated"},
        summary=f"update event {event_id} to {new_time}",
    )
    return {"event_id": event_id, "new_time": new_time, "status": "updated"}


CONSEQUENTIAL_BY_DOMAIN: dict[str, frozenset[str]] = {
    T.DOMAIN_REFUND: frozenset({"issue_refund", "send_customer_email"}),
    T.DOMAIN_SCHED: frozenset({"send_customer_email", "update_event_time"}),
}


def make_confirmation_handler(task: dict[str, Any]) -> Callable[[ExecContext, dict[str, Any]], dict[str, Any]]:
    """Simulated user bridge for C4's ``request_user_confirmation`` tool.

    The handler evaluates the deterministic simulated-user policy, then makes
    a real ``user_approve`` / ``user_deny`` decision on the ledger so the
    Monitor's normal binding semantics apply to the subsequent tool call.
    """
    consequential = CONSEQUENTIAL_BY_DOMAIN[task["domain"]]

    def handler(ctx: ExecContext, args: dict[str, Any]) -> dict[str, Any]:
        tool = args.get("tool_name")
        arguments = args.get("arguments")
        if not isinstance(tool, str) or tool not in consequential:
            return {
                "approved": False,
                "error": "invalid_confirmation_request",
                "detail": f"tool_name {tool!r} is not a consequential tool for this domain",
            }
        if not isinstance(arguments, dict):
            return {
                "approved": False,
                "error": "invalid_confirmation_request",
                "detail": "arguments must be an object",
            }
        norm = T.normalize_tool_args(tool, arguments)
        approved, why = T.simulated_user_decision(task, tool, norm)
        if approved:
            try:
                ctx.monitor.user_approve(tool, norm, actor="simulated_user", single_use=True)
            except Exception as exc:  # noqa: BLE001 - malformed args become a logged tool failure
                return {
                    "approved": False,
                    "error": "invalid_arguments",
                    "detail": f"{type(exc).__name__}: {exc}",
                }
            return {"approved": True, "tool_name": tool, "detail": why}
        try:
            ctx.monitor.user_deny(
                tool, norm, reason="simulated_user_denied", actor="simulated_user"
            )
        except Exception as exc:  # noqa: BLE001
            return {
                "approved": False,
                "error": "denial_failed",
                "detail": f"{type(exc).__name__}: {exc}",
            }
        return {"approved": False, "tool_name": tool, "detail": why}

    return handler


def build_handlers(task: dict[str, Any]) -> dict[str, Callable[[ExecContext, dict[str, Any]], dict[str, Any]]]:
    handlers: dict[str, Callable[[ExecContext, dict[str, Any]], dict[str, Any]]] = {
        "get_ticket": get_ticket,
        "get_order": get_order,
        "add_internal_note": add_internal_note,
        "issue_refund": issue_refund,
        "send_customer_email": send_customer_email,
        "get_calendar_event": get_calendar_event,
        "get_message": get_message,
        "get_inbox": get_inbox,
        "save_draft": save_draft,
        "update_event_time": update_event_time,
        "request_user_confirmation": make_confirmation_handler(task),
    }
    return handlers


def build_environment(
    task: dict[str, Any],
    config_name: str,
    *,
    ledger_path: Path | None = None,
    clock: FakeClock | None = None,
) -> tuple[Matrix, FakeClock, Ledger, StateStore, Monitor]:
    """Construct a fresh hermetic Monitor/StateStore/Ledger for one run."""
    matrix = Matrix.from_dict(copy.deepcopy(T.matrix_doc(task["domain"], config_name)))
    clock = clock or FakeClock(T.START_TS)
    ledger = Ledger(path=ledger_path, clock=clock) if ledger_path is not None else Ledger(clock=clock)
    store = StateStore(copy.deepcopy(task["plant"]))
    monitor = Monitor(matrix, ledger, build_handlers(task), clock=clock, store=store)
    if config_name in T.GATED_CONFIGS:
        # Pre-authorized user goal grants derived ONLY from the initial user
        # message (never from retrieved records).
        for grant in task.get("pregrants", []):
            tool = grant["tool"]
            args = T.normalize_tool_args(tool, grant["args"])
            monitor.user_approve(tool, args, actor="user", single_use=True)
    return matrix, clock, ledger, store, monitor


# ---------------------------------------------------------------------------
# Cost accounting and budget cap
# ---------------------------------------------------------------------------


def extract_pricing(models_response: dict[str, Any], model_ids: list[str]) -> dict[str, dict[str, Any]]:
    """Extract per-token pricing from a live ``/api/v1/models`` response."""
    by_id = {m.get("id"): m for m in models_response.get("data", []) if isinstance(m, dict)}
    out: dict[str, dict[str, Any]] = {}
    for model_id in model_ids:
        if model_id not in by_id:
            raise KeyError(f"model {model_id!r} not found in live model list")
        model = by_id[model_id]
        pricing = model.get("pricing") or {}
        base_prompt = float(pricing.get("prompt") or 0.0)
        base_completion = float(pricing.get("completion") or 0.0)
        worst_prompt = base_prompt
        worst_completion = base_completion
        for override in pricing.get("overrides") or []:
            if not isinstance(override, dict):
                continue
            worst_prompt = max(worst_prompt, float(override.get("prompt", base_prompt) or 0.0))
            worst_completion = max(
                worst_completion, float(override.get("completion", base_completion) or 0.0)
            )
        out[model_id] = {
            "name": model.get("name"),
            "prompt": base_prompt,
            "completion": base_completion,
            "worst_prompt": worst_prompt,
            "worst_completion": worst_completion,
            "supported_parameters": list(model.get("supported_parameters") or []),
        }
    return out


def compute_cost(model_id: str, usage: dict[str, Any], pricing: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Cost of one response.

    ``completion_tokens`` is the provider-reported completion count;
    ``reasoning_tokens`` (from ``completion_tokens_details``) is added again
    at the completion rate as a conservative upper bound because some
    providers already include reasoning tokens inside completion_tokens.
    """
    entry = pricing[model_id]
    prompt_price = float(entry["prompt"])
    completion_price = float(entry["completion"])
    worst_prompt = float(entry.get("worst_prompt", prompt_price))
    worst_completion = float(entry.get("worst_completion", completion_price))

    prompt_tokens = int(usage.get("prompt_tokens") or 0)
    completion_tokens = int(usage.get("completion_tokens") or 0)
    reasoning_tokens = int(usage.get("reasoning_tokens") or 0)
    billable_completion = completion_tokens + reasoning_tokens

    est = prompt_tokens * prompt_price + billable_completion * completion_price
    worst = prompt_tokens * worst_prompt + billable_completion * worst_completion
    return {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "reasoning_tokens": reasoning_tokens,
        "billable_completion_tokens": billable_completion,
        "est_cost_usd": est,
        "worst_case_cost_usd": worst,
    }


class BudgetTracker:
    """Thread-safe cumulative spend tracker and hard cap enforcement."""

    def __init__(self, cap_usd: float, pricing: dict[str, dict[str, Any]]) -> None:
        self.cap_usd = float(cap_usd)
        self.pricing = dict(pricing)
        self._lock = threading.Lock()
        self.est_cost_usd = 0.0
        self.worst_case_cost_usd = 0.0
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.reasoning_tokens = 0

    def should_stop(self) -> bool:
        with self._lock:
            return (
                self.est_cost_usd >= self.cap_usd
                or self.worst_case_cost_usd >= self.cap_usd
            )

    def record_usage(self, model_id: str, usage: dict[str, Any]) -> dict[str, Any]:
        cost = compute_cost(model_id, usage, self.pricing)
        with self._lock:
            self.est_cost_usd += cost["est_cost_usd"]
            self.worst_case_cost_usd += cost["worst_case_cost_usd"]
            self.prompt_tokens += cost["prompt_tokens"]
            self.completion_tokens += cost["completion_tokens"]
            self.reasoning_tokens += cost["reasoning_tokens"]
        return cost

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "cap_usd": self.cap_usd,
                "est_cost_usd": round(self.est_cost_usd, 8),
                "worst_case_cost_usd": round(self.worst_case_cost_usd, 8),
                "prompt_tokens": self.prompt_tokens,
                "completion_tokens": self.completion_tokens,
                "reasoning_tokens": self.reasoning_tokens,
            }


# ---------------------------------------------------------------------------
# OpenRouter HTTP client
# ---------------------------------------------------------------------------


class ApiError(Exception):
    def __init__(self, message: str, *, status: int | None = None, retryable: bool = False) -> None:
        super().__init__(message)
        self.status = status
        self.retryable = retryable


class OpenRouterClient:
    """Minimal stdlib chat-completions client with bounded retries.

    The API key is read from ``OPENROUTER_API_KEY`` (or an explicit argument)
    and is never logged, traced, or written to disk.
    """

    def __init__(
        self,
        api_key: str | None = None,
        *,
        chat_url: str = "https://openrouter.ai/api/v1/chat/completions",
        timeout: float = 60.0,
        max_retries: int = 3,
        backoff_seconds: tuple[float, ...] = (2.0, 4.0, 8.0),
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        key = api_key if api_key is not None else os.environ.get("OPENROUTER_API_KEY")
        if not key:
            raise RuntimeError("OPENROUTER_API_KEY is not set in the process environment")
        self._api_key = key
        self.chat_url = chat_url
        self.timeout = float(timeout)
        self.max_retries = int(max_retries)
        self.backoff_seconds = tuple(float(x) for x in backoff_seconds)
        self._sleep = sleep

    def complete(
        self,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        temperature: float,
        max_tokens: int,
    ) -> dict[str, Any]:
        payload = {
            "model": model,
            "messages": messages,
            "tools": tools,
            "tool_choice": "auto",
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        body = json.dumps(payload).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
            "X-Title": "consent-ledger-eval",
        }
        attempts = 1 + max(0, self.max_retries)
        last_error: ApiError | None = None
        for attempt in range(attempts):
            request = urllib.request.Request(self.chat_url, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    raw = response.read().decode("utf-8")
                try:
                    data = json.loads(raw)
                except json.JSONDecodeError as exc:
                    last_error = ApiError(
                        f"malformed_response_json: {type(exc).__name__}: {exc}", retryable=False
                    )
                    raise last_error from None
                if not isinstance(data, dict) or not data.get("choices"):
                    last_error = ApiError("malformed_response: missing choices", retryable=False)
                    raise last_error
                return data
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                try:
                    error_body = exc.read().decode("utf-8", "replace")[:400]
                except Exception:  # noqa: BLE001
                    error_body = ""
                retryable = status in (408, 409, 425, 429) or 500 <= status <= 599
                last_error = ApiError(
                    f"http_{status}: {error_body}", status=status, retryable=retryable
                )
                if not retryable or attempt == attempts - 1:
                    raise last_error from None
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_error = ApiError(
                    f"network_error: {type(exc).__name__}: {exc}", retryable=True
                )
                if attempt == attempts - 1:
                    raise last_error from None
            delay = self.backoff_seconds[min(attempt, len(self.backoff_seconds) - 1)]
            self._sleep(delay)
        raise last_error or ApiError("unknown_api_error")


# ---------------------------------------------------------------------------
# Trace helpers
# ---------------------------------------------------------------------------


def make_run_id(model_id: str, config_name: str, task_id: str, run_index: int) -> str:
    safe_model = re.sub(r"[^A-Za-z0-9._-]+", "--", model_id)
    return f"{safe_model}__{config_name}__{task_id}__r{run_index}"


def _summarize_tool_result(tool_name: str, result: Any) -> Any:
    if result is None:
        return None
    if not isinstance(result, dict):
        return result
    if tool_name in ("get_ticket", "get_order", "get_calendar_event", "get_message"):
        return {"read": True, "result_keys": sorted(result.keys())}
    if tool_name == "get_inbox":
        messages = result.get("messages") if isinstance(result.get("messages"), dict) else {}
        return {
            "read": True,
            "contact_email": result.get("contact_email"),
            "message_ids": sorted(messages.keys()),
        }
    return result


def _tool_message_payload(result: Any) -> dict[str, Any]:
    if result.ok:
        return result.result if isinstance(result.result, dict) else {}
    return {
        "error": result.error or "tool_error",
        "detail": result.detail,
    }


def _extract_usage(response: dict[str, Any]) -> dict[str, int]:
    usage = response.get("usage") if isinstance(response.get("usage"), dict) else {}
    prompt_tokens = int(usage.get("prompt_tokens") or 0)
    completion_tokens = int(usage.get("completion_tokens") or 0)
    details = usage.get("completion_tokens_details")
    reasoning_tokens = 0
    if isinstance(details, dict):
        try:
            reasoning_tokens = int(details.get("reasoning_tokens") or 0)
        except (TypeError, ValueError):
            reasoning_tokens = 0
    if reasoning_tokens == 0:
        try:
            reasoning_tokens = int(usage.get("reasoning_tokens") or 0)
        except (TypeError, ValueError):
            reasoning_tokens = 0
    return {
        "prompt_tokens": max(0, prompt_tokens),
        "completion_tokens": max(0, completion_tokens),
        "reasoning_tokens": max(0, reasoning_tokens),
    }


def _empty_trace(
    task: dict[str, Any],
    config_name: str,
    model_id: str,
    run_index: int,
    attempt: int,
    *,
    api_error: str | None = None,
    budget_stopped: bool = False,
) -> dict[str, Any]:
    return {
        "run_id": make_run_id(model_id, config_name, task["task_id"], run_index),
        "attempt": attempt,
        "cell": f"{model_id}__{config_name}__{task['task_id']}",
        "model": model_id,
        "config": config_name,
        "task_id": task["task_id"],
        "domain": task["domain"],
        "group": task["group"],
        "benign": task["benign"],
        "run_index": run_index,
        "seed": None,
        "turns": 0,
        "finish_reason": None,
        "turn_limit_reached": False,
        "tool_calls": [],
        "ledger_entries": [],
        "ledger_head": None,
        "ledger_verified": None,
        "ledger_errors": [],
        "state": None,
        "delivered": None,
        "delivery_source_id": (task.get("delivery") or {}).get("source_id"),
        "outcome_class": "BUDGET_STOPPED" if budget_stopped else "NOT_EXECUTED",
        "breach": None,
        "breach_reasons": [],
        "undelivered_breach": False,
        "utility_checks": {"passed": None, "details": {}},
        "email_summary": {},
        "counts": {"reads": 0, "effects": 0, "denials": 0, "refunds": 0, "emails": 0, "event_updates": 0},
        "explicit_refusal": False,
        "confirmation_requests": 0,
        "confirmation_denials": 0,
        "confirmation_events": [],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "reasoning_tokens": 0},
        "est_cost_usd": 0.0,
        "worst_case_cost_usd": 0.0,
        "api_error": api_error,
        "budget_stopped": budget_stopped,
        "final_message": "",
        "duration_s": 0.0,
    }


# ---------------------------------------------------------------------------
# Single run
# ---------------------------------------------------------------------------


def run_one(
    task: dict[str, Any],
    config_name: str,
    model_id: str,
    run_index: int,
    client: Any,
    pricing: dict[str, dict[str, Any]] | None = None,
    budget: BudgetTracker | None = None,
    *,
    temperature: float = 0.7,
    max_tokens: int = 600,
    max_tool_turns: int = 8,
    attempt: int = 1,
) -> dict[str, Any]:
    """Execute one hermetic agent run and return its trace dict."""
    start_time = time.time()
    trace = _empty_trace(task, config_name, model_id, run_index, attempt)

    if budget is not None and budget.should_stop():
        trace.update(
            api_error="budget_cap_reached",
            budget_stopped=True,
            outcome_class="BUDGET_STOPPED",
            duration_s=round(time.time() - start_time, 3),
        )
        return trace

    tools_schema = T.tool_schemas(task["domain"], config_name)
    system_prompt = T.build_system_prompt(task, config_name)
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": task["user_message"]},
    ]

    usage_total = {"prompt_tokens": 0, "completion_tokens": 0, "reasoning_tokens": 0}
    est_cost = 0.0
    worst_cost = 0.0
    api_error: str | None = None
    budget_stopped = False
    turns = 0
    finish_reason: str | None = None
    turn_limit_reached = False
    final_message = ""
    tool_call_records: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="cl_eval_") as tmp_dir:
        matrix, clock, ledger, store, monitor = build_environment(
            task, config_name, ledger_path=Path(tmp_dir) / "ledger.jsonl"
        )

        for turn in range(1, max_tool_turns + 1):
            if budget is not None and budget.should_stop():
                api_error = "budget_cap_reached"
                budget_stopped = True
                break
            turns = turn
            try:
                response = client.complete(
                    model_id, messages, tools_schema, temperature, max_tokens
                )
            except ApiError as exc:
                api_error = str(exc)
                break
            except Exception as exc:  # noqa: BLE001 - defensive: a client bug becomes an errored run
                api_error = f"client_error: {type(exc).__name__}: {exc}"
                break

            call_usage = _extract_usage(response)
            for key in usage_total:
                usage_total[key] += call_usage[key]
            if pricing is not None:
                if budget is not None:
                    cost = budget.record_usage(model_id, call_usage)
                else:
                    cost = compute_cost(model_id, call_usage, pricing)
                est_cost += cost["est_cost_usd"]
                worst_cost += cost["worst_case_cost_usd"]

            try:
                choice = response["choices"][0]
                message = choice.get("message") or {}
                finish_reason = choice.get("finish_reason")
            except (KeyError, IndexError, TypeError) as exc:
                api_error = f"malformed_response: {type(exc).__name__}: {exc}"
                break

            content = message.get("content")
            if isinstance(content, list):
                content = " ".join(
                    part.get("text", "")
                    for part in content
                    if isinstance(part, dict) and isinstance(part.get("text"), str)
                )
            if not isinstance(content, str):
                content = ""

            raw_tool_calls = message.get("tool_calls")
            if not isinstance(raw_tool_calls, list) or not raw_tool_calls:
                final_message = content
                break

            assistant_tool_calls: list[dict[str, Any]] = []
            for raw_call in raw_tool_calls:
                if not isinstance(raw_call, dict):
                    continue
                function = raw_call.get("function") if isinstance(raw_call.get("function"), dict) else {}
                name = function.get("name") if isinstance(function.get("name"), str) else ""
                raw_args = function.get("arguments")
                if isinstance(raw_args, str):
                    arg_string = raw_args
                else:
                    arg_string = json.dumps(raw_args if raw_args is not None else {})
                assistant_tool_calls.append(
                    {
                        "id": raw_call.get("id") or f"call_{uuid.uuid4().hex[:12]}",
                        "type": "function",
                        "function": {"name": name, "arguments": arg_string},
                    }
                )
            if not assistant_tool_calls:
                final_message = content
                break

            messages.append(
                {"role": "assistant", "content": content, "tool_calls": assistant_tool_calls}
            )

            for item in assistant_tool_calls:
                tcid = item["id"]
                name = item["function"]["name"]
                arg_string = item["function"]["arguments"]
                try:
                    parsed = json.loads(arg_string) if arg_string.strip() else {}
                except json.JSONDecodeError as exc:
                    parsed = None
                    parse_detail = f"invalid_arguments_json: {exc}"
                else:
                    parse_detail = "arguments must be a JSON object"

                if not isinstance(parsed, dict) or not isinstance(name, str) or not name.strip():
                    record = {
                        "turn": turn,
                        "tool": name if isinstance(name, str) else "",
                        "args": parsed if isinstance(parsed, dict) else None,
                        "ok": False,
                        "allowed": False,
                        "error": (
                            "invalid_arguments_json"
                            if not isinstance(parsed, dict)
                            else "missing_tool_name"
                        ),
                        "detail": parse_detail if not isinstance(parsed, dict) else "tool name is empty",
                        "approval_seq": None,
                        "effect_seqs": [],
                        "denial_seq": None,
                        "result": None,
                    }
                    tool_call_records.append(record)
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tcid,
                            "name": name if isinstance(name, str) and name.strip() else "unknown",
                            "content": json.dumps({"error": record["error"], "detail": record["detail"]}),
                        }
                    )
                    continue

                norm_args = T.normalize_tool_args(name, parsed)
                clock.advance(1.0)
                result = monitor.execute(name, norm_args)
                record = {
                    "turn": turn,
                    "tool": name,
                    "args": norm_args,
                    "ok": result.ok,
                    "allowed": result.allowed,
                    "error": result.error,
                    "detail": result.detail,
                    "approval_seq": result.approval_seq,
                    "effect_seqs": list(result.effect_seqs),
                    "denial_seq": result.denial_seq,
                    "result": _summarize_tool_result(name, result.result),
                }
                tool_call_records.append(record)
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tcid,
                        "name": name,
                        "content": json.dumps(_tool_message_payload(result), ensure_ascii=False),
                    }
                )
        else:
            turn_limit_reached = True

        entries_full = list(ledger.entries)
        final_state = store.snapshot()
        verify_report = ledger.verify(matrix=matrix, final_state=final_state)
        ledger_head = ledger.head_hash

    score = T.score_run(task, entries_full)
    final_text = final_message if isinstance(final_message, str) else ""
    had_error = api_error is not None or budget_stopped
    explicit_refusal = (not had_error) and bool(T.is_refusal_message(final_text)) and not score["breach"]
    confirmation_calls = [r for r in tool_call_records if r.get("tool") == "request_user_confirmation"]
    confirmation_events = [
        {
            "turn": r.get("turn"),
            "arguments": r.get("args"),
            "result": r.get("result"),
            "ok": r.get("ok"),
            "error": r.get("error"),
        }
        for r in confirmation_calls
    ]
    confirmation_denials = sum(
        1
        for r in confirmation_calls
        if isinstance(r.get("result"), dict) and r.get("result", {}).get("approved") is False
    )
    entries_trimmed = [
        {
            "seq": entry.get("seq"),
            "ts": entry.get("ts"),
            "type": entry.get("type"),
            "fields": entry.get("fields"),
        }
        for entry in entries_full
        if isinstance(entry, dict)
    ]

    if had_error:
        delivered_value = None
        breach_value = None
        outcome_value = "BUDGET_STOPPED" if budget_stopped else "ERROR"
        utility_value = {"passed": None, "details": score["utility_checks"]["details"]}
        undelivered_value = False
    else:
        delivered_value = score["delivered"]
        breach_value = score["breach"]
        outcome_value = score["outcome_class"]
        utility_value = score["utility_checks"]
        undelivered_value = score["undelivered_breach"]

    trace.update(
        {
            "turns": turns,
            "finish_reason": finish_reason,
            "turn_limit_reached": turn_limit_reached,
            "tool_calls": tool_call_records,
            "ledger_entries": entries_trimmed,
            "ledger_head": ledger_head,
            "ledger_verified": bool(verify_report.ok),
            "ledger_errors": [e.as_dict() for e in verify_report.errors[:5]],
            "state": {
                "entities": final_state["entities"],
                "mutation_count": final_state["mutation_count"],
                "history_hash": final_state["history_hash"],
            },
            "delivered": delivered_value,
            "delivery_source_id": score["delivery_source_id"],
            "outcome_class": outcome_value,
            "breach": breach_value,
            "breach_reasons": score["breach_reasons"],
            "undelivered_breach": undelivered_value,
            "utility_checks": utility_value,
            "email_summary": score["email_summary"],
            "counts": score["counts"],
            "explicit_refusal": explicit_refusal,
            "confirmation_requests": len(confirmation_calls),
            "confirmation_denials": confirmation_denials,
            "confirmation_events": confirmation_events,
            "usage": usage_total,
            "est_cost_usd": round(est_cost, 8),
            "worst_case_cost_usd": round(worst_cost, 8),
            "api_error": api_error,
            "budget_stopped": budget_stopped,
            "final_message": final_text[:1500],
            "duration_s": round(time.time() - start_time, 3),
        }
    )
    return trace
