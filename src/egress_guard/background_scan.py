"""egress_guard/background_scan.py — CLI-facing name for the background-egress AST guard.

The implementation lives in :mod:`egress_guard.ast_guard`; this module re-exports it
under the name the console script (``egress-guard-scan``) and the docs refer to. Import
either one — they are the same objects.
"""

from __future__ import annotations

from .ast_guard import (  # noqa: F401
    DEFAULT_BANNED,
    DEFAULT_LOOP_HINTS,
    DEFAULT_PUBLIC_CONTEXT,
    DEFAULT_SKIP_DIRS,
    GuardConfig,
    Offender,
    ParseFailure,
    ScanResult,
    format_report,
    main,
    scan_file,
    scan_source,
    scan_tree,
)

__all__ = [
    "DEFAULT_BANNED",
    "DEFAULT_LOOP_HINTS",
    "DEFAULT_PUBLIC_CONTEXT",
    "DEFAULT_SKIP_DIRS",
    "GuardConfig",
    "Offender",
    "ParseFailure",
    "ScanResult",
    "format_report",
    "main",
    "scan_file",
    "scan_source",
    "scan_tree",
]

if __name__ == "__main__":
    import sys

    sys.exit(main())
