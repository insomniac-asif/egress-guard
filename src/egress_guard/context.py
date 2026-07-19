"""egress_guard/context.py — the personal-turn flag and its single sanctioned escape.

A request-scoped ContextVar the host arms for any turn (or background task) that may
carry personal content. `gateway.register_classifiers(personal_turn_get=is_personal_turn)`
wires it into classification as the highest-trust signal.

`public_context()` is the ONLY sanctioned way for a background loop to reach a hosted
provider: wrap the single call, and only ever feed it data verified to carry nothing
personal. It is scoped and reset on exit so the opt-out can never linger into the next
call. `egress_guard.background_scan` string-matches this name, so renaming it locally
means telling the scanner via EGRESS_GUARD_PUBLIC_CONTEXT.
"""
from __future__ import annotations

import contextlib
from contextvars import ContextVar

PERSONAL_TURN: ContextVar = ContextVar("egress_guard_personal_turn", default=False)


def is_personal_turn() -> bool:
    """Getter to hand to gateway.register_classifiers(personal_turn_get=...)."""
    try:
        return bool(PERSONAL_TURN.get())
    except Exception:
        return True  # fail-closed: if the flag cannot be read, assume personal


def arm_background_privacy() -> None:
    """Call ONCE at the top of any background-loop / cron coroutine. Marks the whole
    task context personal so the hosted chain fail-closes unless a specific call is
    explicitly opted out via public_context(). Local inference is unaffected — it never
    leaves the machine. Fail-quiet: never break a loop from starting."""
    try:
        PERSONAL_TURN.set(True)
    except Exception:
        pass


@contextlib.contextmanager
def public_context():
    """The ONLY sanctioned escape hatch for a background loop to reach a hosted
    provider: wrap the single call in `with public_context():` AND only ever feed it
    data verified to carry nothing personal (public market prices, public web text).
    Scoped + reset on exit so it never lingers into the next call."""
    tok = PERSONAL_TURN.set(False)
    try:
        yield
    finally:
        try:
            PERSONAL_TURN.reset(tok)
        except Exception:
            pass


@contextlib.contextmanager
def background_privacy():
    """Scoped form of arm_background_privacy(): arms the gate for the block and resets
    on exit. Use for a clean unit of work; use arm_background_privacy() for a
    `while True` that should stay armed throughout."""
    tok = PERSONAL_TURN.set(True)
    try:
        yield
    finally:
        try:
            PERSONAL_TURN.reset(tok)
        except Exception:
            pass
