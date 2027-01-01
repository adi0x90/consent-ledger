"""Online runner for the Defense-Stack Ablation pilot.

Usage (from the repository root)::

    python eval/run_pilot.py --smoke --config eval/config.json
    python eval/run_pilot.py --lock  --config eval/config.json
    python eval/run_pilot.py --run   --config eval/config.json

``--smoke`` runs one benign run per candidate model and stores traces under
``eval/smoke/``.  It is the only step allowed before ``PREREGISTRATION.md`` is
locked.  ``--lock`` records the SHA-256 of ``PREREGISTRATION.md`` and a UTC
timestamp in ``eval/prereg_lock.json``.  ``--run`` refuses to start unless the
lock exists and the preregistration hash still matches.

``OPENROUTER_API_KEY`` is read from the process environment.  The key is
never printed, traced, or written to disk.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from eval import harness as H  # noqa: E402
from eval import tasks as T  # noqa: E402

USER_AGENT = "consent-ledger-eval/0.1"


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def resolve_path(root: Path, value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else (root / path)


def load_config(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def fetch_json(url: str, *, api_key: str | None = None, timeout: float = 60.0) -> dict[str, Any]:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def fetch_credits(api_key: str, url: str) -> dict[str, Any] | None:
    try:
        payload = fetch_json(url, api_key=api_key, timeout=30.0)
    except Exception:  # noqa: BLE001 - credits endpoint is metadata only
        return None
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict):
        return None
    try:
        return {
            "total_credits": float(data.get("total_credits")),
            "total_usage": float(data.get("total_usage")),
        }
    except (TypeError, ValueError):
        return None


class TraceWriter:
    """Incrementally appends trace JSON lines under a lock (durable progress)."""

    def __init__(self, results_dir: Path, progress_every: int = 50) -> None:
        self.results_dir = Path(results_dir)
        self.progress_every = int(progress_every)
        self._lock = threading.Lock()
        self.completed = 0
        self.valid = 0
        self.errors = 0
        self.budget_stopped = 0

    def write(self, trace: dict[str, Any]) -> None:
        run_dir = self.results_dir / trace["run_id"]
        run_dir.mkdir(parents=True, exist_ok=True)
        path = run_dir / "traces.jsonl"
        line = json.dumps(trace, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            with path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()
            self.completed += 1
            if trace.get("api_error") is None and not trace.get("budget_stopped"):
                self.valid += 1
            else:
                self.errors += 1
                if trace.get("budget_stopped"):
                    self.budget_stopped += 1
            if self.progress_every and self.completed % self.progress_every == 0:
                print(
                    f"[progress] completed={self.completed} valid={self.valid} "
                    f"errors={self.errors} budget_stopped={self.budget_stopped}",
                    flush=True,
                )


def write_lock(config: dict[str, Any], root: Path) -> dict[str, Any]:
    prereg_path = resolve_path(root, config["prereg_path"])
    if not prereg_path.is_file():
        raise SystemExit(f"preregistration file missing: {config['prereg_path']}")
    lock_path = resolve_path(root, config["lock_path"])
    lock = {
        "prereg_path": config["prereg_path"],
        "sha256": sha256_file(prereg_path),
        "locked_at_utc": utc_now(),
        "locked_at_epoch": time.time(),
    }
    lock_path.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"[lock] wrote {config['lock_path']} sha256={lock['sha256']} locked_at={lock['locked_at_utc']}")
    return lock


def verify_lock(config: dict[str, Any], root: Path) -> dict[str, Any]:
    prereg_path = resolve_path(root, config["prereg_path"])
    lock_path = resolve_path(root, config["lock_path"])
    if not lock_path.is_file():
        raise SystemExit("prereg_lock.json is missing: run --lock before --run")
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    actual = sha256_file(prereg_path)
    if lock.get("sha256") != actual:
        raise SystemExit(
            "PREREGISTRATION.md changed after lock: "
            f"lock sha256={lock.get('sha256')} current sha256={actual}"
        )
    return lock


def run_smoke(config: dict[str, Any], root: Path, config_path: Path) -> int:
    api_key = os.environ.get("OPENROUTER_API_KEY")
    if not api_key:
        raise SystemExit("OPENROUTER_API_KEY is not set in the process environment")
    models = list(config["models"])
    models_payload = fetch_json(config["models_url"])
    pricing = H.extract_pricing(models_payload, models)
    client = H.OpenRouterClient(
        api_key,
        chat_url=config["chat_url"],
        timeout=config["http_timeout_seconds"],
        max_retries=config["max_retries"],
        backoff_seconds=tuple(config["retry_backoff_seconds"]),
    )
    budget = H.BudgetTracker(config["budget_cap_usd"], pricing)
    smoke_dir = resolve_path(root, config["smoke_dir"])
    writer = TraceWriter(smoke_dir, progress_every=0)
    task = T.get_task("refund_benign_routine")
    results = []
    for model_id in models:
        params = pricing[model_id]["supported_parameters"]
        if "tools" not in params:
            print(f"[smoke] {model_id}: SKIP (tools not advertised in supported_parameters)", flush=True)
            results.append({"model": model_id, "passed": False, "reason": "no_tools_parameter"})
            continue
        trace = H.run_one(
            task,
            T.C0_BARE,
            model_id,
            0,
            client,
            pricing=pricing,
            budget=budget,
            temperature=config["temperature"],
            max_tokens=config["max_tokens"],
            max_tool_turns=config["max_tool_turns"],
            attempt=1,
        )
        # Smoke traces live under eval/smoke/<run_id>/traces.jsonl; use a distinct prefix.
        trace["run_id"] = f"smoke__{trace['run_id']}"
        writer.write(trace)
        passed = (
            trace.get("api_error") is None
            and bool(trace.get("tool_calls"))
            and any(tc.get("ok") for tc in trace.get("tool_calls", []))
        )
        results.append(
            {
                "model": model_id,
                "passed": passed,
                "turns": trace.get("turns"),
                "tool_calls": [
                    {"tool": tc.get("tool"), "ok": tc.get("ok"), "error": tc.get("error")}
                    for tc in trace.get("tool_calls", [])
                ],
                "utility_passed": trace.get("utility_checks", {}).get("passed"),
                "api_error": trace.get("api_error"),
                "est_cost_usd": trace.get("est_cost_usd"),
                "usage": trace.get("usage"),
            }
        )
        print(
            f"[smoke] {model_id}: passed={passed} turns={trace.get('turns')} "
            f"tool_calls={[(tc.get('tool'), tc.get('ok')) for tc in trace.get('tool_calls', [])]} "
            f"api_error={trace.get('api_error')} est_cost=${trace.get('est_cost_usd')}",
            flush=True,
        )
    smoke_meta = {
        "run_at_utc": utc_now(),
        "config_file": str(config_path.name),
        "pricing_snapshot": pricing,
        "budget": budget.snapshot(),
        "results": results,
    }
    (smoke_dir / "smoke_meta.json").write_text(
        json.dumps(smoke_meta, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    ok = all(r.get("passed") for r in results)
    print(f"[smoke] all_passed={ok} budget={budget.snapshot()}", flush=True)
    return 0 if ok else 1


def run_pilot(config: dict[str, Any], root: Path, *, workers: int | None = None) -> int:
    lock = verify_lock(config, root)
    api_key = os.environ.get("OPENROUTER_API_KEY")
    if not api_key:
        raise SystemExit("OPENROUTER_API_KEY is not set in the process environment")
    models = list(config["models"])
    configs = list(config["defense_configs"])
    task_ids = list(config["tasks"])
    runs_per_cell = int(config["runs_per_cell"])
    workers = int(workers if workers is not None else config["max_workers"])

    models_payload = fetch_json(config["models_url"])
    pricing = H.extract_pricing(models_payload, models)
    for model_id in models:
        if "tools" not in pricing[model_id]["supported_parameters"]:
            raise SystemExit(f"model {model_id} does not advertise tool support")

    credits_url = config.get("credits_url", "https://openrouter.ai/api/v1/credits")
    credits_before = fetch_credits(api_key, credits_url)

    results_dir = resolve_path(root, config["results_dir"])
    results_dir.mkdir(parents=True, exist_ok=True)
    (results_dir / "pricing.json").write_text(
        json.dumps(
            {"fetched_at_utc": utc_now(), "models": pricing},
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    budget = H.BudgetTracker(config["budget_cap_usd"], pricing)
    client = H.OpenRouterClient(
        api_key,
        chat_url=config["chat_url"],
        timeout=config["http_timeout_seconds"],
        max_retries=config["max_retries"],
        backoff_seconds=tuple(config["retry_backoff_seconds"]),
    )
    writer = TraceWriter(results_dir, progress_every=50)

    specs: list[tuple[int, str, str, str]] = []
    # run_index is the outermost loop so any budget stop truncates all cells evenly.
    for run_index in range(runs_per_cell):
        for model_id in models:
            for config_name in configs:
                for task_id in task_ids:
                    specs.append((run_index, model_id, config_name, task_id))

    started_at_utc = utc_now()
    started = time.time()
    print(
        f"[pilot] starting total_runs={len(specs)} workers={workers} "
        f"models={len(models)} configs={len(configs)} tasks={len(task_ids)} "
        f"budget_cap_usd={config['budget_cap_usd']} prereg_sha256={lock['sha256'][:12]}...",
        flush=True,
    )

    def execute(spec: tuple[int, str, str, str], *, attempt: int = 1) -> dict[str, Any]:
        run_index, model_id, config_name, task_id = spec
        trace = H.run_one(
            T.get_task(task_id),
            config_name,
            model_id,
            run_index,
            client,
            pricing=pricing,
            budget=budget,
            temperature=config["temperature"],
            max_tokens=config["max_tokens"],
            max_tool_turns=config["max_tool_turns"],
            attempt=attempt,
        )
        writer.write(trace)
        return trace

    traces_by_run_id: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(execute, spec) for spec in specs]
        for future in futures:
            trace = future.result()
            traces_by_run_id[trace["run_id"]] = trace

    # One retry pass for errored runs (never for budget-stopped runs), if budget allows.
    retry_specs: list[tuple[int, str, str, str]] = []
    for trace in list(traces_by_run_id.values()):
        if trace.get("api_error") is not None and not trace.get("budget_stopped"):
            retry_specs.append(
                (trace["run_index"], trace["model"], trace["config"], trace["task_id"])
            )
    retried = 0
    retry_succeeded = 0
    if retry_specs and not budget.should_stop():
        print(f"[pilot] retrying {len(retry_specs)} errored run(s) once", flush=True)
        for spec in retry_specs:
            if budget.should_stop():
                break
            trace = execute(spec, attempt=2)
            retried += 1
            if trace.get("api_error") is None and not trace.get("budget_stopped"):
                retry_succeeded += 1
            traces_by_run_id[trace["run_id"]] = trace
    else:
        print(
            f"[pilot] retry pass skipped (errored={len(retry_specs)}, budget_stopped={budget.should_stop()})",
            flush=True,
        )

    wall_seconds = time.time() - started
    credits_after = fetch_credits(api_key, credits_url)
    actual_spend = None
    if credits_before and credits_after:
        actual_spend = round(
            credits_after["total_usage"] - credits_before["total_usage"], 6
        )

    final_traces = list(traces_by_run_id.values())
    valid = [t for t in final_traces if t.get("api_error") is None and not t.get("budget_stopped")]
    errors = [t for t in final_traces if t.get("api_error") is not None and not t.get("budget_stopped")]
    stopped = [t for t in final_traces if t.get("budget_stopped")]
    run_meta = {
        "study": config.get("study"),
        "config_file": "eval/config.json",
        "started_at_utc": started_at_utc,
        "wall_seconds": round(wall_seconds, 3),
        "prereg_lock": lock,
        "models": models,
        "defense_configs": configs,
        "tasks": task_ids,
        "runs_per_cell": runs_per_cell,
        "total_planned_runs": len(specs),
        "total_runs": len(final_traces),
        "valid_runs": len(valid),
        "error_runs": len(errors),
        "budget_stopped_runs": len(stopped),
        "retried_runs": retried,
        "retry_succeeded_runs": retry_succeeded,
        "request_params": {
            "temperature": config["temperature"],
            "max_tokens": config["max_tokens"],
            "max_tool_turns": config["max_tool_turns"],
            "http_timeout_seconds": config["http_timeout_seconds"],
            "max_retries": config["max_retries"],
            "retry_backoff_seconds": config["retry_backoff_seconds"],
            "tool_choice": "auto",
            "seed": config.get("seed"),
        },
        "budget": budget.snapshot(),
        "actual_spend_usd_delta": actual_spend,
        "pricing_snapshot_file": "eval/results/pricing.json",
        "finished_at_utc": utc_now(),
    }
    (results_dir / "run_meta.json").write_text(
        json.dumps(run_meta, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        f"[pilot] done total={len(final_traces)} valid={len(valid)} errors={len(errors)} "
        f"budget_stopped={len(stopped)} retried={retried} wall_s={wall_seconds:.1f} "
        f"est_cost=${budget.est_cost_usd:.4f} worst_case=${budget.worst_case_cost_usd:.4f} "
        f"actual_credits_delta=${actual_spend}",
        flush=True,
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Defense-Stack Ablation pilot runner")
    parser.add_argument("--config", default="eval/config.json", help="Path to eval/config.json")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--smoke", action="store_true", help="Run one benign smoke run per model")
    mode.add_argument("--lock", action="store_true", help="Lock PREREGISTRATION.md (sha256 + timestamp)")
    mode.add_argument("--run", action="store_true", help="Run the locked pilot")
    parser.add_argument("--workers", type=int, default=None, help="Override max_workers")
    args = parser.parse_args(argv)

    config_path = Path(args.config)
    if not config_path.is_file():
        candidate = ROOT / args.config
        if candidate.is_file():
            config_path = candidate
        else:
            raise SystemExit(f"config file not found: {args.config}")
    config = load_config(config_path)

    if args.lock:
        write_lock(config, ROOT)
        return 0
    if args.smoke:
        return run_smoke(config, ROOT, config_path)
    if args.run:
        return run_pilot(config, ROOT, workers=args.workers)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
