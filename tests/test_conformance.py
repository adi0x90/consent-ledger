from __future__ import annotations

from consent_ledger.conformance import CHECKS, run_conformance


def test_conformance_suite_has_at_least_twenty_properties():
    results = run_conformance()
    assert len(results) == len(CHECKS)
    assert len(results) >= 20
    names = [result.name for result in results]
    assert len(set(names)) == len(names)


def test_all_conformance_properties_pass():
    results = run_conformance()
    failures = [f"{r.name}: {r.detail}" for r in results if not r.passed]
    assert not failures, "\n".join(failures)
    assert all(result.detail for result in results)


def test_conformance_is_repeatable():
    first = run_conformance()
    second = run_conformance()
    assert [(r.name, r.passed) for r in first] == [(r.name, r.passed) for r in second]
    assert all(r.passed for r in second)
