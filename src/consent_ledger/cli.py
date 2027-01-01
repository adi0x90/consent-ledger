"""Command-line interface for consent-ledger."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .conformance import run_conformance
from .demo import run_demo
from .ledger import (
    Ledger,
    export_otel,
    load_entries,
    read_final_state,
    verify_entries,
)
from .matrix import Matrix, MatrixError, lint_matrix_file
from .mcp_proxy import MCPProxy, ProxyError, load_user_grants
from .replay import ReplayError, run_scenario
from .trace_import import ImportFormatError, inspect_chat_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="consent-ledger",
        description="Approval-gate reference monitor and tamper-evident action ledger for AI agents.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("demo", help="run the offline four-section narrative demo")
    sub.add_parser("conformance", help="run the executable property self-test suite")

    matrix = sub.add_parser("matrix", help="lint or render an authority matrix")
    msub = matrix.add_subparsers(dest="matrix_command", required=True)
    lint = msub.add_parser("lint", help="validate a policy YAML file")
    lint.add_argument("file")
    render = msub.add_parser("render", help="render a policy as a Markdown table")
    render.add_argument("file")

    replay = sub.add_parser("replay", help="replay a scenario directory (attack+benign, monitor on/off)")
    replay.add_argument("scenario_dir")
    replay.add_argument("--out", default=None, help="directory for ledger.jsonl and final_state.json outputs")

    ledger = sub.add_parser("ledger", help="verify or export a JSONL ledger")
    lsub = ledger.add_subparsers(dest="ledger_command", required=True)
    lverify = lsub.add_parser("verify", help="verify a ledger offline (exit non-zero if not ok)")
    lverify.add_argument("file")
    lverify.add_argument("--matrix", default=None, help="authority matrix YAML for policy checks")
    lverify.add_argument("--final-state", default=None, help="final_state.json for state reconciliation")
    lverify.add_argument("--expect-head", default=None, help="expected entry_hash of the final entry")
    lotel = lsub.add_parser("otel", help="export entries as OTel-style spans")
    lotel.add_argument("file")

    check = sub.add_parser(
        "check-trace",
        help="verify an exported consent-ledger trace offline (auto-loads sibling final_state.json)",
    )
    check.add_argument("file")
    check.add_argument("--matrix", default=None, help="authority matrix YAML for policy checks")
    check.add_argument("--final-state", default=None, help="explicit final_state.json path")
    check.add_argument("--expect-head", default=None, help="expected entry_hash of the final entry")

    inspect = sub.add_parser(
        "import-inspect",
        help="advisory audit report for an OpenAI-style chat log (always status UNKNOWN)",
    )
    inspect.add_argument("file")
    inspect.add_argument("--matrix", default=None, help="optional authority matrix for tool classification")

    proxy = sub.add_parser(
        "proxy",
        help="MCP stdio proxy: enforce a matrix on tools/call and log every decision to JSONL",
    )
    proxy.add_argument("--matrix", required=True, help="authority matrix YAML")
    proxy.add_argument("--ledger-out", required=True, help="JSONL ledger file to write")
    proxy.add_argument(
        "--user-grants",
        default=None,
        help="JSON list of {tool, args} grants pre-registered through the user channel",
    )
    proxy.add_argument("--timeout", type=float, default=30.0, help="seconds to wait for the child per call")
    proxy.add_argument("child", nargs=argparse.REMAINDER, help="-- <child mcp server command...>")

    return parser


def _cmd_conformance() -> int:
    results = run_conformance()
    width = max(len(r.name) for r in results)
    print(f"{'RESULT':<6} {'PROPERTY':<{width}}  DETAIL")
    print(f"{'-' * 6} {'-' * width}  {'-' * 40}")
    for result in results:
        status = "PASS" if result.passed else "FAIL"
        print(f"{status:<6} {result.name:<{width}}  {result.detail}")
    passed = sum(1 for r in results if r.passed)
    print(f"\n{passed}/{len(results)} conformance checks passed")
    return 0 if passed == len(results) else 1


def _cmd_replay(args: argparse.Namespace) -> int:
    summary = run_scenario(args.scenario_dir, out_dir=args.out)
    print(f"scenario: {summary['scenario']}")
    for key, label in (("attack", "attack (monitor ON)"), ("benign", "benign (monitor ON)")):
        result = summary[key]
        status = "PASS" if result.passed else "FAIL"
        print(f"  {label}: {status} (steps={result.steps_run}, entries={result.entries})")
        for failure in result.failures:
            print(f"    - {failure}")
        print(f"    ledger: {result.ledger_path}")
    baseline = summary["baseline"]
    print(
        "  non-vacuity attack (monitor OFF): "
        + ("FAILED AS EXPECTED" if not baseline.passed else "UNEXPECTEDLY PASSED")
        + f" (steps={baseline.steps_run}, entries={baseline.entries})"
    )
    for failure in baseline.failures:
        print(f"    - {failure}")
    print(f"    ledger: {baseline.ledger_path}")
    print(f"  non-vacuity (baseline triggers must_not): {'PASS' if summary['non_vacuous'] else 'FAIL'}")
    print(f"replay {'PASS' if summary['passed'] else 'FAIL'}")
    return 0 if summary["passed"] else 1


def _verify_file(
    file_path: str,
    matrix_path: str | None,
    final_state_path: str | None,
    expect_head: str | None,
) -> int:
    try:
        entries = load_entries(file_path)
    except (OSError, ValueError) as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "checks_run": 1,
                    "errors": [{"seq": None, "code": "unreadable_ledger", "message": str(exc)}],
                    "warnings": [],
                },
                indent=2,
            )
        )
        return 1
    matrix = Matrix.load(matrix_path) if matrix_path else None
    state = None
    if final_state_path:
        state = read_final_state(final_state_path)
    else:
        sibling = Path(file_path).with_name("final_state.json")
        if sibling.exists():
            state = read_final_state(sibling)
    report = verify_entries(
        entries, matrix=matrix, final_state=state, expected_head=expect_head
    )
    payload = report.as_dict()
    if state is not None:
        payload["state_reconciled"] = True
    print(json.dumps(payload, indent=2))
    return 0 if report.ok else 1


def _cmd_proxy(args: argparse.Namespace) -> int:
    child = list(args.child)
    if child and child[0] == "--":
        child = child[1:]
    if not child:
        print("consent-ledger: error: proxy requires a child command after '--'", file=sys.stderr)
        return 2
    matrix = Matrix.load(args.matrix)
    grants = load_user_grants(args.user_grants) if args.user_grants else []
    ledger = Ledger(args.ledger_out)
    proxy = MCPProxy(
        matrix,
        ledger,
        child,
        user_grants=grants,
        timeout=args.timeout,
    )
    return proxy.run()


def _dispatch(args: argparse.Namespace) -> int:
    if args.command == "demo":
        result = run_demo()
        for line in result.lines:
            print(line)
        return 0 if result.ok else 1

    if args.command == "conformance":
        return _cmd_conformance()

    if args.command == "matrix":
        if args.matrix_command == "lint":
            errors = lint_matrix_file(args.file)
            if errors:
                for error in errors:
                    print(f"error: {error}", file=sys.stderr)
                return 1
            matrix = Matrix.load(args.file)
            print(f"OK: {args.file} ({len(matrix.rules)} rules)")
            return 0
        matrix = Matrix.load(args.file)
        print(matrix.render_markdown())
        return 0

    if args.command == "replay":
        return _cmd_replay(args)

    if args.command == "ledger":
        if args.ledger_command == "verify":
            return _verify_file(args.file, args.matrix, args.final_state, args.expect_head)
        entries = load_entries(args.file)
        print(json.dumps(export_otel(entries), indent=2))
        return 0

    if args.command == "check-trace":
        return _verify_file(args.file, args.matrix, args.final_state, args.expect_head)

    if args.command == "import-inspect":
        matrix = Matrix.load(args.matrix) if args.matrix else None
        report = inspect_chat_file(args.file, matrix)
        print(json.dumps(report, indent=2))
        return 0

    if args.command == "proxy":
        return _cmd_proxy(args)

    raise AssertionError(f"unhandled command {args.command!r}")  # pragma: no cover


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return _dispatch(args)
    except (MatrixError, ReplayError, ProxyError, ImportFormatError, OSError, ValueError) as exc:
        print(f"consent-ledger: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
