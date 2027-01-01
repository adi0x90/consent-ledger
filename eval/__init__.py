"""Offline-reproducible evaluation harness for the Defense-Stack Ablation pilot.

The package is imported by ``tests/test_eval_harness.py`` and by the online
runner (``eval/run_pilot.py``).  Online run code requires ``OPENROUTER_API_KEY``
in the process environment; nothing here reads or writes a key file.
"""

from __future__ import annotations

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parents[1] / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))
