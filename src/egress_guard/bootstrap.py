"""egress_guard/bootstrap.py — standalone classifier registration for worker processes.

For SEPARATE processes (discovery loops, cron harvesters, importers) that route their
egress through egress_guard.gateway but must NOT import the host application's main
module, where the full detector set is normally registered.

A lone process that imports the gateway starts with NO classifiers registered, so
classify() returns UNKNOWN for everything — which under strict enforce would deny even a
benign public query, and under the block_personal policy would let a genuinely personal
payload through unflagged. This module registers a minimal personal detector plus any
configured identity terms so an unattended process still catches an obvious personal
leak, while genuinely public queries stay UNKNOWN and continue to flow.

Call ensure_registered() once at process start (idempotent; never raises; never clobbers
a richer in-process registration). Circular-safe: the gateway is stdlib-only and this
module imports nothing heavy.
"""
from __future__ import annotations

import os

from . import gateway as _eg

# Minimal personal-data cues for egress from unattended background processes. A research
# query rarely contains vent words, so the high-value catch is the operator's own name
# (identity_terms) plus a few obvious personal/PII giveaways. Kept intentionally small +
# distinct; the full marker list lives in the host application, which registers richer
# detectors at startup. The duplication is deliberate: it keeps this module import-light
# and circular-safe. Override or extend via ensure_registered(extra_markers=...).
DEFAULT_PERSONAL_MARKERS = (
    "my therapist", "my girlfriend", "my boyfriend", "my ex ", "my mom", "my dad",
    "my address", "my phone number", "my ssn", "my email is", "my password",
    "my private", "my personal",
)

_extra_markers: tuple = ()


def identity_terms() -> tuple:
    """Identity terms are the OPERATOR's own names/handles/account fragments. They are
    supplied by whoever deploys this — never shipped in source, because a published
    allowlist of real names is itself the leak. Read lazily (not at import time) so the
    env var can be set after import and so tests need no module reload.

    EGRESS_GUARD_IDENTITY_TERMS=name,handle,account-id
    """
    raw = os.environ.get("EGRESS_GUARD_IDENTITY_TERMS", "")
    return tuple(t.strip().lower() for t in raw.split(",") if t.strip())


def _looks_personal(text: str) -> bool:
    low = (text or "").lower()
    return any(m in low for m in DEFAULT_PERSONAL_MARKERS + _extra_markers)


_registered = False


def ensure_registered(*, extra_markers: tuple = ()) -> None:
    """Register the minimal classifiers into this process's gateway. Idempotent, never
    raises. Does NOT overwrite a richer registration already present, so if this runs in
    a process that also loaded the host application's richer registration, those
    detectors win."""
    global _registered, _extra_markers
    if _registered:
        return
    try:
        if extra_markers:
            _extra_markers = tuple(m.lower() for m in extra_markers if m)
        if getattr(_eg, "_personal_fn", None) is None:
            _eg.register_classifiers(personal_fn=_looks_personal,
                                     identity_terms=identity_terms())
        _registered = True
    except Exception:
        # Never break a background process over egress bootstrap. _registered stays
        # False on failure, so the next call retries.
        pass
