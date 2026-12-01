"""egress_guard.gateway — the single choke point for hosted-provider egress.

Every byte destined for a hosted LLM or search provider passes through this module.
It classifies the FULL assembled outbound payload (not just the current user message)
and, in enforce mode, permits egress ONLY for positively-asserted VERIFIED_PUBLIC
data — everything personal defaults local.

Why it exists: a real leak found in a personal-assistant agent. Personal-ness was
classified from the CURRENT user message only, while an always-appended
"conversation so far" history block was included in every outbound payload. A bare
follow-up like "why?" after a personal turn therefore shipped the prior transcript to
a hosted provider even though the follow-up itself contained nothing personal.
Classifying the WHOLE assembled payload at wire time closes that: by the time the
request is built, the history text is inside `prompt`, so the same detectors see it.

MODES:
  - "audit" (the default): classify + log + PASS THROUGH. Zero behavior change, so it
    is safe to enable against a live application. Produces the ground-truth log that
    every later decision (financial policy, detector thresholds) is tuned on.
  - "enforce": a non-VERIFIED_PUBLIC payload is refused ('' or a local reroute).
    Detector error / timeout / unknown ⇒ PERSONAL (fail-closed).

SELF-CONTAINED BY DESIGN: the personal-content and financial detectors, the
byte-exact personal sentinel, the owner-identity terms, and the personal-turn flag
getter are INJECTED via register_classifiers(). So this module imports instantly, has
zero third-party dependencies, and is fully unit-testable offline WITHOUT importing
the host application. Wiring the real detectors in is a separate, explicit step
performed by the host at startup.

With NO detectors registered, classify() returns UNKNOWN unless an envelope asserts
a classification. Enforce-mode hosted calls refuse UNKNOWN regardless of policy.
The legacy decide/note_egress and public-data preflights can still permit UNKNOWN,
so calling register_classifiers() (or using egress_guard.bootstrap) is still required.

The audit log is hash-only — it never records payload content.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import time
import warnings
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Iterable, Optional


class Classification(str, Enum):
    VERIFIED_PUBLIC = "verified_public"   # the ONLY label allowed out in enforce mode
    PERSONAL = "personal"                 # memory/transcripts/people/voice/vision
    FINANCIAL = "financial"               # real account/P&L — local by policy
    TRANSCRIPT = "transcript"             # recalled conversation history
    LOCAL_ONLY = "local_only"             # explicitly pinned local
    UNKNOWN = "unknown"                   # fail-closed default → treated as PERSONAL


# Hosted calls always require this set in enforce mode, regardless of ENFORCE_POLICY.
_ALLOWED_ENFORCE = frozenset({Classification.VERIFIED_PUBLIC})

# Legacy "block_personal" preflights deny positively personal classes; UNKNOWN still
# flows there to support unmigrated call sites. This does not authorize hosted_reply
# or text through egress_ok, which require a VERIFIED_PUBLIC assertion.
_DENIED_BLOCK_PERSONAL = frozenset({
    Classification.PERSONAL,
    Classification.FINANCIAL,
    Classification.TRANSCRIPT,
    Classification.LOCAL_ONLY,
})

# Tailscale CGNAT range. Python's ipaddress.is_private does NOT cover 100.64.0.0/10
# (verified: 100.64.0.1 -> is_private=False), so is_local_endpoint checks it
# explicitly. A tailnet address is by definition a node in the operator's own device
# fleet, so a 100.64/10 destination is treated as local.
_TAILSCALE_CGNAT = ipaddress.ip_network("100.64.0.0/10")

# Bare-hostname allowlist: hosts that are NOT IP literals but ARE local nodes.
# Only universally-safe defaults ship here. Add your own fleet nodes via
# EGRESS_GUARD_FLEET_HOSTS=nodeA,nodeB — never hard-code machine names into a
# published allowlist. Everything else that isn't an IP literal is treated as REMOTE.
_FLEET_HOSTNAMES = frozenset({
    "localhost",
    "host.docker.internal",
    "host.wsl.internal",
})


@dataclass(frozen=True)
class PrivacyEnvelope:
    """An explicit classification asserted by a caller. The ONLY way to positively
    assert VERIFIED_PUBLIC — the gateway never infers 'public' from the mere absence
    of PII hits."""
    classification: Classification
    source: str
    reason: str = ""
    session_id: Optional[str] = None


# --------------------------------------------------------------------------- #
# Wire-time configuration (injected; all optional so tests stay hermetic)
# --------------------------------------------------------------------------- #
def _env_mode() -> str:
    """Resolve the egress mode from the environment, defaulting to the safe 'audit'.
    Making MODE env-driven means the enforce flip is a one-line config change
    (EGRESS_GUARD_MODE=enforce) + restart — instantly reversible, no code edit."""
    m = (os.environ.get("EGRESS_GUARD_MODE") or "audit").strip().lower()
    return m if m in ("audit", "enforce") else "audit"


def _env_policy() -> str:
    """Resolve the enforce policy. EGRESS_GUARD_POLICY is the documented name;
    EGRESS_GUARD_ENFORCE_POLICY is accepted as an alias. Anything unrecognized falls
    back to the default rather than erroring — a malformed env var must never widen
    the policy by accident, and it must never stop the host from booting."""
    raw = (os.environ.get("EGRESS_GUARD_POLICY")
           or os.environ.get("EGRESS_GUARD_ENFORCE_POLICY")
           or "block_personal").strip().lower()
    return raw if raw in ("strict", "block_personal") else "block_personal"


def _default_audit_path() -> str:
    """Where the hash-only audit log is written.

    WHY not next to the source: deriving the path from __file__ writes inside the
    installed package, which breaks under pip install, read-only mounts and
    containers. EGRESS_GUARD_AUDIT_PATH overrides; otherwise this follows the XDG
    state convention, which is where 'data a program keeps between runs' belongs.
    Resolution lives in a function so tests can point it at a temp file."""
    explicit = (os.environ.get("EGRESS_GUARD_AUDIT_PATH") or "").strip()
    if explicit:
        return explicit
    state = (os.environ.get("XDG_STATE_HOME") or "").strip() \
        or os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(state, "egress-guard", "egress_audit.jsonl")


MODE: str = _env_mode()               # "audit" | "enforce" (flip via EGRESS_GUARD_MODE)

# Which enforce RULE applies to decide/note_egress once MODE=enforce.
# "block_personal" denies _DENIED_BLOCK_PERSONAL; "strict" allows _ALLOWED_ENFORCE.
# hosted_reply, would_egress and text through egress_ok require _ALLOWED_ENFORCE.
ENFORCE_POLICY: str = _env_policy()

# NOTE: the audit log is append-only with no rotation and no size cap. On a busy agent
# the JSONL grows without bound; rotate it externally (logrotate, a cron truncate) if
# that matters to you.
AUDIT_PATH: str = _default_audit_path()

_personal_fn: Optional[Callable[[str], bool]] = None
_financial_fn: Optional[Callable[[str], bool]] = None
_personal_turn_get: Optional[Callable[[], bool]] = None
_personal_mark: str = ""
_identity_terms: tuple[str, ...] = ()

_warned_no_detectors: bool = False


def register_classifiers(*, personal_fn: Callable[[str], bool] | None = None,
                         financial_fn: Callable[[str], bool] | None = None,
                         personal_turn_get: Callable[[], bool] | None = None,
                         personal_mark: str = "",
                         identity_terms: Iterable[str] = ()) -> None:
    """Wire the real detectors in — called once by the host application at startup.
    Everything is optional; an unregistered detector simply doesn't vote."""
    global _personal_fn, _financial_fn, _personal_turn_get, _personal_mark, _identity_terms
    if personal_fn is not None:
        _personal_fn = personal_fn
    if financial_fn is not None:
        _financial_fn = financial_fn
    if personal_turn_get is not None:
        _personal_turn_get = personal_turn_get
    if personal_mark:
        _personal_mark = personal_mark
    if identity_terms:
        _identity_terms = tuple(t for t in identity_terms if t)


def detectors_registered() -> bool:
    """True if ANY classifier input has been wired. False means classify() can only
    ever return UNKNOWN (or an envelope's own label)."""
    return bool(_personal_fn or _financial_fn or _personal_turn_get
                or _personal_mark or _identity_terms)


def _warn_if_unconfigured() -> None:
    """Emit exactly one warning if an egress entry point is used with no detectors
    registered. Legacy preflights can allow UNKNOWN, so missing configuration must be
    visible even though hosted_reply refuses it in enforce mode. Fired from the entry
    points, not from classify(), so pure classification unit tests stay quiet."""
    global _warned_no_detectors
    if _warned_no_detectors or detectors_registered():
        return
    _warned_no_detectors = True
    warnings.warn(
        "egress_guard: no classifiers registered — classify() will return UNKNOWN for "
        "unlabelled input. Enforce-mode hosted calls require VERIFIED_PUBLIC. Call "
        "egress_guard.register_classifiers(...) at startup.",
        stacklevel=3,
    )


def set_mode(mode: str) -> None:
    global MODE
    if mode not in ("audit", "enforce"):
        raise ValueError("mode must be 'audit' or 'enforce'")
    MODE = mode


def get_mode() -> str:
    return MODE


def set_enforce_policy(policy: str) -> None:
    """Runtime counterpart to EGRESS_GUARD_POLICY. Exists so a host (or a test) can
    change the posture without relying on import-time env resolution."""
    global ENFORCE_POLICY
    if policy not in ("strict", "block_personal"):
        raise ValueError("policy must be 'strict' or 'block_personal'")
    ENFORCE_POLICY = policy


def get_enforce_policy() -> str:
    return ENFORCE_POLICY


def set_audit_path(path: str) -> None:
    """Redirect the hash-only audit log (tests, or a host with its own log layout)."""
    global AUDIT_PATH
    AUDIT_PATH = path


def get_audit_path() -> str:
    return AUDIT_PATH


# --------------------------------------------------------------------------- #
# Classification — layered, deterministic, over the FULL payload
# --------------------------------------------------------------------------- #
def classify(text: str, *, envelope: PrivacyEnvelope | None = None) -> Classification:
    """Classify an outbound payload. Order matters: a positive VERIFIED_PUBLIC
    assertion wins; otherwise any personal signal (turn flag, byte-exact sentinel,
    detector, identity term) => PERSONAL; financial => FINANCIAL; else UNKNOWN
    (fail-closed). Every layer is wrapped so a detector fault can NEVER fall through
    to 'allowed' — it degrades toward PERSONAL."""
    # 1. Positive public assertion is the only path to VERIFIED_PUBLIC.
    if envelope is not None and envelope.classification == Classification.VERIFIED_PUBLIC:
        return Classification.VERIFIED_PUBLIC
    if envelope is not None and envelope.classification in (
            Classification.PERSONAL, Classification.FINANCIAL,
            Classification.LOCAL_ONLY, Classification.TRANSCRIPT):
        return envelope.classification

    t = text if isinstance(text, str) else ("" if text is None else str(text))

    # 2. Armed personal turn (request-path or background-loop) — highest-trust signal.
    try:
        if _personal_turn_get is not None and _personal_turn_get():
            return Classification.PERSONAL
    except Exception:
        return Classification.PERSONAL  # fail-closed

    # 3. Byte-exact personal sentinel (incl. its U+2063 separators — NO normalization).
    if _personal_mark and _personal_mark in t:
        return Classification.PERSONAL

    # 4. Financial detector (routed local by policy; kept distinct for the audit log).
    try:
        if _financial_fn is not None and _financial_fn(t):
            return Classification.FINANCIAL
    except Exception:
        return Classification.PERSONAL  # fail-closed

    # 5. Personal-content detector over the WHOLE payload — this is the leak fix.
    try:
        if _personal_fn is not None and _personal_fn(t):
            return Classification.PERSONAL
    except Exception:
        return Classification.PERSONAL  # fail-closed

    # 6. Owner-identity terms (names/handles/account fragments) anywhere in the payload.
    if _identity_terms:
        low = t.lower()
        for term in _identity_terms:
            if term and term.lower() in low:
                return Classification.PERSONAL

    # 7. Nothing asserted it public and nothing flagged it personal -> UNKNOWN.
    #    Fail-closed: enforce mode treats UNKNOWN like PERSONAL.
    return Classification.UNKNOWN


def _would_block(cls: Classification, policy: str = "strict") -> bool:
    """What ENFORCE would do to this classification, independent of the current MODE.
    `policy` is the CALL SITE's lane: "hosted" requires VERIFIED_PUBLIC, "public"
    blocks personal/financial, and "strict" honors the legacy ENFORCE_POLICY."""
    if policy == "hosted":
        return cls not in _ALLOWED_ENFORCE
    if policy == "public":
        return cls in (Classification.PERSONAL, Classification.FINANCIAL)
    if ENFORCE_POLICY == "strict":
        return cls not in _ALLOWED_ENFORCE
    return cls in _DENIED_BLOCK_PERSONAL


def _is_allowed(cls: Classification, policy: str = "strict") -> bool:
    """Enforce-mode gate. Audit mode allows everything (logs only)."""
    if MODE == "audit":
        return True
    return not _would_block(cls, policy)


def _audit(provider: str, cls: Classification, allowed: bool, payload: str,
           source: str, latency_ms: float | None = None, policy: str = "strict") -> None:
    """Append one hash-only line to the audit log. Best-effort — never raises,
    never records content (only a sha256 of the payload + its length)."""
    try:
        rec = {
            "ts": round(time.time(), 3),
            "provider": provider,
            "source": source,
            "classification": cls.value,
            "decision": "allow" if allowed else "deny",
            # Shadow-enforce signal: what enforce mode WOULD do, logged even in audit
            # mode so the accumulated log shows exactly what the flip will block.
            # MUST match the policy the CALL SITE actually uses, else the flip decision is
            # made on bad data: hosted_reply and egress_ok text require VERIFIED_PUBLIC;
            # legacy lanes honor ENFORCE_POLICY; public-data blocks PERSONAL/FINANCIAL.
            "would_block": _would_block(cls, policy),
            "policy": policy,
            "enforce_policy": ENFORCE_POLICY,
            "mode": MODE,
            "len": len(payload or ""),
            "sha256": hashlib.sha256((payload or "").encode("utf-8", "replace")).hexdigest(),
        }
        if latency_ms is not None:
            rec["latency_ms"] = round(latency_ms, 1)
        parent = os.path.dirname(AUDIT_PATH)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(AUDIT_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
    except Exception:
        pass


# --------------------------------------------------------------------------- #
# The choke point
# --------------------------------------------------------------------------- #
def hosted_reply(prompt: str, *, provider: str, call_fn: Callable[..., str],
                 envelope: PrivacyEnvelope | None = None, source: str = "",
                 on_refuse: str = "", **call_kwargs) -> str:
    """Route one hosted-provider call through the gateway.

    `call_fn` is the real provider primitive (e.g. your `_openai_chat_raw` /
    `_groq_reply_raw` function). At wire time each primitive is rebound to a shim that
    routes through this function, so no call site can bypass the gateway by accident.
    In AUDIT mode the payload always passes to call_fn (zero behavior change) after
    being classified + logged. In ENFORCE mode a non-VERIFIED_PUBLIC payload is refused
    with `on_refuse` — default '', the empty-string 'provider failed' contract most
    callers already tolerate — and the would-be call is logged as a deny.
    """
    _warn_if_unconfigured()
    cls = classify(prompt, envelope=envelope)
    allowed = _is_allowed(cls, "hosted")
    src = source or provider
    if not allowed:
        _audit(provider, cls, False, prompt, src, policy="hosted")
        return on_refuse
    t0 = time.time()
    try:
        out = call_fn(prompt, **call_kwargs)
    finally:
        _audit(provider, cls, True, prompt, src, latency_ms=(time.time() - t0) * 1000.0,
               policy="hosted")
    return out if isinstance(out, str) else ("" if out is None else str(out))


def would_egress(prompt: str, *, envelope: PrivacyEnvelope | None = None) -> tuple[bool, Classification]:
    """Read-only hosted_reply preflight: (allowed?, classification) without calling out."""
    cls = classify(prompt, envelope=envelope)
    return _is_allowed(cls, "hosted"), cls


def _fleet_hostnames() -> frozenset[str]:
    extra = os.environ.get("EGRESS_GUARD_FLEET_HOSTS") or ""
    if not extra:
        return _FLEET_HOSTNAMES
    return _FLEET_HOSTNAMES | frozenset(h.strip().lower() for h in extra.split(",") if h.strip())


def is_local_endpoint(url: str) -> bool:
    """True iff `url` targets a local/fleet host: a loopback / RFC1918 / link-local /
    Tailscale IP LITERAL, or an explicitly allow-listed local hostname (localhost, a
    *.local mDNS name, or a fleet node in _FLEET_HOSTNAMES / EGRESS_GUARD_FLEET_HOSTS).

    SECURITY (was a CVE-class bug): the old version prefix-matched the hostname STRING, so
    `10.evil.com` / `192.168.evil.com` / `172.16.evil.com` — attacker-controlled hosts —
    read as LOCAL and skipped the gateway. Now a name is parsed as an IP first; a value
    that merely LOOKS like a private IP but isn't an IP literal is a hostname, so unless it
    is explicitly allow-listed it is REMOTE. No DNS resolution is done on purpose: resolving
    a name to decide 'local' opens a DNS-rebinding / TOCTOU hole (resolve->private,
    connect->public). Locality is decided from the literal host + the explicit allowlist.

    Consequence worth knowing: a local model host that is NOT an IP literal (say
    `ollama.lan`) reads as REMOTE until you add it to EGRESS_GUARD_FLEET_HOSTS. That is
    fail-closed and intended, not a bug.

    Used by the non-LLM egress sites (speech-to-text / vision / context compaction) to treat
    a LOCAL model endpoint as no-egress. Stdlib-only; fail-closed (empty/unparseable ->
    remote)."""
    try:
        from urllib.parse import urlparse
        raw = url or ""
        host = (urlparse(raw if "://" in raw else "http://" + raw).hostname or "").strip().lower()
    except Exception:
        return False
    if not host:
        return False
    # 1) IP literal? Decide by parsed range — NEVER by string prefix.
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if ip.is_loopback or ip.is_private or ip.is_link_local:
            return True
        if ip.version == 4 and ip in _TAILSCALE_CGNAT:   # 100.64/10 (is_private misses it)
            return True
        return False   # a global IP literal (8.8.8.8, ...) is remote
    # 2) Hostname (not an IP literal): local only if explicitly allow-listed / mDNS.
    if host in _fleet_hostnames() or host.endswith(".local"):
        return True
    return False


def decide(text: str, *, envelope: PrivacyEnvelope | None = None) -> tuple[bool, Classification]:
    """Fail-closed text decision: (allowed, classification). Belt-and-suspenders over
    classify()'s per-layer fail-closed — ANY exception degrades to PERSONAL (deny in
    enforce). Use this (not raw classify) wherever a call site must honor a verdict."""
    try:
        cls = classify(text, envelope=envelope)
    except Exception:
        cls = Classification.PERSONAL
    return _is_allowed(cls), cls


def egress_ok(text: str | None = None, *, provider: str, source: str = "",
              envelope: PrivacyEnvelope | None = None, kind: str = "text",
              endpoint: str | None = None) -> bool:
    """THE single-call enforcing preflight for egress call sites. Returns True if the
    caller may transmit, False if it MUST refuse (the hash-only audit line is already
    written either way). Designed to be impossible to misuse: one bool, honored inline.

      kind="text"   -> classify the actual outbound payload content (LLM / search text).
                       Enforce requires an explicit VERIFIED_PUBLIC assertion. Use
                       egress_ok_public for public discovery / search queries.
      kind="binary" -> audio/image have no text to classify, so classify by ENDPOINT
                       LOCALITY: a non-local endpoint => PERSONAL (the operator's voice
                       and photos) => denied in enforce; a local model endpoint =>
                       LOCAL_ONLY (allowed).

    Self-contained FAIL-CLOSED: any internal error => refuse in enforce mode, allow in
    audit mode (so audit-mode rollouts can never break, enforce-mode can never leak on a
    fault). Callers use it as: `if not egress_ok(...): return <refusal>`."""
    _warn_if_unconfigured()
    try:
        if kind == "binary":
            ep = endpoint or provider
            # A LOCAL model endpoint is not egress at all -> always allowed (both modes).
            if is_local_endpoint(ep):
                _audit(provider, Classification.LOCAL_ONLY, True, ep or "", source or provider)
                return True
            # Audio or image bytes to a NON-local endpoint means the operator's voice or
            # photos are leaving the machine => PERSONAL.
            allowed = _is_allowed(Classification.PERSONAL)
            _audit(provider, Classification.PERSONAL, allowed, ep or "", source or provider)
            return allowed
        _, cls = decide(text or "", envelope=envelope)
        allowed = _is_allowed(cls, "hosted")
        _audit(provider, cls, allowed, text or "", source or provider, policy="hosted")
        return allowed
    except Exception:
        return MODE != "enforce"


def egress_ok_public(text: str | None = None, *, provider: str, source: str = "",
                     envelope: PrivacyEnvelope | None = None) -> bool:
    """Preflight for PUBLIC-DATA egress — the background discovery / search / harvest
    loops that query PUBLIC services (web search, code search, forum APIs) with a search
    term. Policy is BLOCK-PERSONAL, not ALLOW-ONLY-PUBLIC: the outbound is a query to a
    public endpoint, so it is allowed UNLESS the payload is positively classified
    PERSONAL or FINANCIAL (e.g. the operator's name or personal details leaked into the
    search query). Without this, such a query would classify UNKNOWN and be denied under
    enforce, breaking every research loop. Still hash-only audit-logged (with the
    would_block shadow field). Self-contained FAIL-CLOSED: any fault => refuse in
    enforce, allow in audit."""
    _warn_if_unconfigured()
    try:
        _, cls = decide(text or "", envelope=envelope)
        blocked = (MODE == "enforce") and cls in (Classification.PERSONAL, Classification.FINANCIAL)
        _audit(provider, cls, (not blocked), text or "", source or provider, policy="public")
        return not blocked
    except Exception:
        return MODE != "enforce"


def note_egress(text: str, *, provider: str, source: str = "",
                envelope: PrivacyEnvelope | None = None) -> tuple[bool, Classification]:
    """Preflight for a NON-LLM hosted egress that can't go through hosted_reply
    (there is no call_fn to wrap) — e.g. a web-search helper's outbound query.
    Classifies + appends the same hash-only audit line, and returns
    (allowed, classification). In audit mode `allowed` is always True (proceed
    unchanged). In enforce mode this legacy preflight follows ENFORCE_POLICY:
    "block_personal" denies PERSONAL, FINANCIAL, TRANSCRIPT and LOCAL_ONLY but
    permits UNKNOWN; "strict" allows only VERIFIED_PUBLIC. The caller must honor
    allowed=False via its own ''-on-failure path. Unlike this preflight,
    hosted_reply, would_egress and text through egress_ok require VERIFIED_PUBLIC
    under both enforce policies."""
    _warn_if_unconfigured()
    cls = classify(text, envelope=envelope)
    allowed = _is_allowed(cls)
    _audit(provider, cls, allowed, text or "", source or provider)
    return allowed, cls


def audit_only(prompt: str, *, provider: str, source: str = "",
               envelope: PrivacyEnvelope | None = None) -> Classification:
    """Preflight for STREAMING egress paths that cannot route through hosted_reply
    without wrapping/consuming a generator — e.g. a streaming completion helper that
    yields tokens rather than returning a string. Classifies the fully-assembled
    outbound payload and appends the hash-only audit line, then returns the
    classification. It NEVER blocks the call and NEVER raises — audit semantics
    regardless of MODE; enforcing the streaming paths is a later, separate step."""
    _warn_if_unconfigured()
    try:
        cls = classify(prompt, envelope=envelope)
    except Exception:
        cls = Classification.PERSONAL  # fail-closed label for the log
    _audit(provider, cls, True, prompt or "", source or provider)
    return cls


# --------------------------------------------------------------------------- #
# Sticky session taint: a personal turn taints the session so a later benign
# follow-up ("why?", "go on") that carries the prior transcript in an appended
# history block routes LOCAL instead of egressing to a hosted provider.
#
# The host calls tick_session() once per turn and, when is_sticky(), prepends the
# personal mark so the existing classification path routes the turn locally.
# State is in-memory and is lost on restart BY DESIGN — a host that needs
# cross-restart stickiness should re-derive taint from its own conversation
# history on load.
#
# Known limitation: _taint is unbounded. Entries are only dropped when is_sticky()
# or tick_session() is called for that specific session_id, so a long-lived process
# handling many distinct ids will accumulate them. Fine for single-operator use;
# sweep it yourself if you run this in a multi-tenant service.
# --------------------------------------------------------------------------- #
_taint: dict = {}
_clock = time.time  # injectable in tests


def mark_personal(session_id, *, turns: int = 8, ttl_s: int = 1800) -> None:
    """Taint a session as personal for the next `turns` turns OR `ttl_s` seconds
    (whichever lasts longer). turns defaults to 8 because a typical conversation-recall
    window pulls ~6 turns — the taint must outlast recall depth, or the recalled
    transcript egresses just after the taint lapses."""
    if not session_id:
        return
    _taint[str(session_id)] = {"turns": max(1, int(turns)), "expires": _clock() + ttl_s}


def is_sticky(session_id) -> bool:
    """True while the session is still tainted (turn window OR TTL still holds)."""
    if not session_id:
        return False
    t = _taint.get(str(session_id))
    if not t:
        return False
    if t["turns"] > 0 or _clock() < t["expires"]:
        return True
    _taint.pop(str(session_id), None)
    return False


def tick_session(session_id, *, personal: bool) -> None:
    """Call once per turn AFTER classification. A personal turn (re)marks the session;
    a non-personal turn decrements the turn window (the TTL still holds it sticky
    until it lapses)."""
    if not session_id:
        return
    sid = str(session_id)
    if personal:
        mark_personal(sid)
        return
    t = _taint.get(sid)
    if t:
        t["turns"] = max(0, t["turns"] - 1)
        if t["turns"] <= 0 and _clock() >= t["expires"]:
            _taint.pop(sid, None)


def clear_sticky(session_id) -> None:
    """Explicit un-taint (new session, or the operator says 'this thread is public now')."""
    _taint.pop(str(session_id), None)
