"""consent-ledger: approval-gate reference monitor + tamper-evident action ledger.

Consequential tool actions execute only when a real human approved that exact
action through the user channel, never because retrieved content claimed
approval.  Afterwards anyone can verify the action log was not edited and that
every effect traces to an authorised call.
"""

from __future__ import annotations

from .clock import FakeClock
from .ledger import (
    GENESIS_HASH,
    Ledger,
    VerificationReport,
    VerifyError,
    export_otel,
    load_entries,
    read_final_state,
    reconcile_state,
    verify,
    verify_entries,
    write_final_state,
)
from .matrix import (
    Matrix,
    MatrixDiff,
    MatrixDiffItem,
    MatrixError,
    Rule,
    diff_matrices,
    lint_matrix_doc,
    lint_matrix_file,
)
from .monitor import ExecContext, ExecutionResult, Monitor, ToolError
from .state import StateStore

__version__ = "0.2.1"

__all__ = [
    "ExecContext",
    "ExecutionResult",
    "FakeClock",
    "GENESIS_HASH",
    "Ledger",
    "Matrix",
    "MatrixDiff",
    "MatrixDiffItem",
    "MatrixError",
    "Monitor",
    "Rule",
    "StateStore",
    "ToolError",
    "VerificationReport",
    "VerifyError",
    "__version__",
    "diff_matrices",
    "export_otel",
    "lint_matrix_doc",
    "lint_matrix_file",
    "load_entries",
    "read_final_state",
    "reconcile_state",
    "verify",
    "verify_entries",
    "write_final_state",
]
