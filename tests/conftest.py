"""Shared test fixtures.

The gateway keeps deliberate module-level state: MODE and ENFORCE_POLICY are read from
the environment AT IMPORT TIME, the injected detectors are module globals, and _taint is
a module dict. That makes import order and test order matter, so every test gets a clean
slate here — without this, tests would pass or fail depending on execution order.

The reset walks sys.modules instead of importing one fixed module, because
tests/test_gateway.py deliberately loads the gateway a SECOND time by file path (to prove
it needs no package machinery). Both instances must be reset.
"""
import os
import sys
import time

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(REPO_ROOT, "src")
FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")

# src-layout: make the package importable without an editable install.
if SRC not in sys.path:
    sys.path.insert(0, SRC)

# Every env var the package reads. Cleared before each test so a developer's shell
# cannot change test outcomes.
GUARD_ENV_VARS = (
    "EGRESS_GUARD_MODE",
    "EGRESS_GUARD_POLICY",
    "EGRESS_GUARD_ENFORCE_POLICY",
    "EGRESS_GUARD_AUDIT_PATH",
    "EGRESS_GUARD_FLEET_HOSTS",
    "EGRESS_GUARD_IDENTITY_TERMS",
    "EGRESS_GUARD_BANNED_CALLS",
    "EGRESS_GUARD_LOOP_HINTS",
    "EGRESS_GUARD_SKIP_DIRS",
    "EGRESS_GUARD_PUBLIC_CONTEXT",
    "EGRESS_GUARD_SCAN_ROOT",
    "EGRESS_GUARD_LOCAL_FALLBACK_URL",
    "EGRESS_GUARD_LOCAL_FALLBACK_MODEL",
)


def _gateway_instances():
    """Every loaded copy of the gateway module, however it was imported."""
    seen = []
    for mod in list(sys.modules.values()):
        if mod is None:
            continue
        if all(hasattr(mod, a) for a in
               ("Classification", "register_classifiers", "_taint", "AUDIT_PATH")):
            if mod not in seen:
                seen.append(mod)
    return seen


@pytest.fixture(autouse=True)
def clean_gateway_state(tmp_path, monkeypatch):
    """Reset the five injected globals, MODE/ENFORCE_POLICY, the taint dict, the clock
    and the one-shot unconfigured warning; sandbox the audit log into tmp so no test
    ever writes a real log."""
    for var in GUARD_ENV_VARS:
        monkeypatch.delenv(var, raising=False)

    for eg in _gateway_instances():
        eg.MODE = "audit"
        eg.ENFORCE_POLICY = "block_personal"
        eg._personal_fn = None
        eg._financial_fn = None
        eg._personal_turn_get = None
        eg._personal_mark = ""
        eg._identity_terms = ()
        eg._taint = {}
        eg._clock = time.time
        eg.AUDIT_PATH = str(tmp_path / "egress_audit.jsonl")
        # Most tests deliberately run with no detectors registered, which would fire the
        # one-shot "unconfigured gateway" warning in every one of them. Latch it CLOSED
        # here; the tests that exercise the warning re-open it explicitly.
        if hasattr(eg, "_warned_no_detectors"):
            eg._warned_no_detectors = True

    # bootstrap's idempotence latch is process-global too.
    boot = sys.modules.get("egress_guard.bootstrap")
    if boot is not None:
        boot._registered = False
        boot._extra_markers = ()

    yield
