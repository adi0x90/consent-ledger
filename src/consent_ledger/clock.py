"""Clock helpers.  Timestamps everywhere in consent-ledger are unix epoch floats."""

from __future__ import annotations

import time
from typing import Callable

Clock = Callable[[], float]


class FakeClock:
    """Deterministic controllable clock for replay, demos, and tests."""

    def __init__(self, start: float = 1_800_000_000.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        seconds = float(seconds)
        if seconds < 0:
            raise ValueError("FakeClock cannot move backwards")
        self.now += seconds
        return self.now

    def set(self, value: float) -> None:
        self.now = float(value)


def real_clock() -> float:
    return time.time()
