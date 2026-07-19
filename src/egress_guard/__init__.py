"""egress_guard — stop an LLM agent leaking personal data to hosted providers.

A policy gateway that decides whether an outbound payload may reach a hosted LLM or
search provider. Classification is layered and fail-closed: UNKNOWN degrades to
PERSONAL, and "public" is never inferred from the absence of PII hits — it can only
be positively asserted with a PrivacyEnvelope.

Stdlib only. No third-party runtime dependencies.

Quick start::

    import egress_guard as eg

    eg.register_classifiers(
        personal_fn=my_personal_detector,
        identity_terms=("<your-name>", "<your-handle>"),
    )

    if not eg.egress_ok(prompt, provider="openai", source="chat"):
        return local_fallback(prompt)

IMPORTANT — import order: MODE and ENFORCE_POLICY are resolved from the environment
at import time, so setting EGRESS_GUARD_MODE after importing this package has no
effect. Set the env vars before import, or use set_mode() / set_enforce_policy().

This __init__ is deliberately stdlib-only and imports nothing but the gateway, so a
worker process can `from egress_guard import gateway` without dragging in anything
heavy.

Environment variables:
    EGRESS_GUARD_MODE          "audit" (default) | "enforce"
    EGRESS_GUARD_POLICY        "block_personal" (default) | "strict"
                               (EGRESS_GUARD_ENFORCE_POLICY is accepted as an alias)
    EGRESS_GUARD_FLEET_HOSTS   comma-separated extra local hostnames
    EGRESS_GUARD_AUDIT_PATH    override the hash-only audit log location
"""
from .gateway import (
    # types
    Classification,
    PrivacyEnvelope,
    # configuration
    register_classifiers,
    detectors_registered,
    set_mode,
    get_mode,
    set_enforce_policy,
    get_enforce_policy,
    set_audit_path,
    get_audit_path,
    # classification
    classify,
    decide,
    would_egress,
    is_local_endpoint,
    # egress entry points
    hosted_reply,
    egress_ok,
    egress_ok_public,
    note_egress,
    audit_only,
    # sticky session taint
    mark_personal,
    is_sticky,
    tick_session,
    clear_sticky,
)

__version__ = "0.1.0"

__all__ = [
    "Classification",
    "PrivacyEnvelope",
    "register_classifiers",
    "detectors_registered",
    "set_mode",
    "get_mode",
    "set_enforce_policy",
    "get_enforce_policy",
    "set_audit_path",
    "get_audit_path",
    "classify",
    "decide",
    "would_egress",
    "is_local_endpoint",
    "hosted_reply",
    "egress_ok",
    "egress_ok_public",
    "note_egress",
    "audit_only",
    "mark_personal",
    "is_sticky",
    "tick_session",
    "clear_sticky",
    "__version__",
]
