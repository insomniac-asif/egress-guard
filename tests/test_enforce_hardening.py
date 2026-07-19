"""Hardening tests for the gateway core.

Covers three properties an external security review flagged:
  * is_local_endpoint must NOT trust deceptive hostnames (10.evil.com etc.) and MUST
    recognize genuinely local destinations (Tailscale 100.64/10, RFC1918 LAN,
    allow-listed hostnames).
  * decide() must be fail-closed (a detector fault => PERSONAL => deny in enforce).
  * egress_ok() must actually block in enforce mode and pass in audit mode, for both
    text payloads and binary (audio/image) endpoints, and fail closed on internal error.

Stdlib-only import; no host application needed.
"""
import inspect
import json
import os
import sys

# Also runnable directly (`python3 tests/test_enforce_hardening.py`), which has no
# conftest to put the src-layout package on the path.
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from egress_guard import bootstrap as boot  # noqa: E402
from egress_guard import gateway as eg  # noqa: E402


def _reset():
    """Restore a clean audit-mode gateway with no registered detectors. The conftest
    autouse fixture does this between tests; this helper keeps the intent explicit
    inside a test that registers detectors mid-way."""
    eg.set_mode("audit")
    eg.set_enforce_policy("block_personal")
    # register_classifiers only *sets* non-None; force-clear the module globals directly.
    eg._personal_fn = None
    eg._financial_fn = None
    eg._personal_turn_get = None
    eg._personal_mark = ""
    eg._identity_terms = ()
    eg._warned_no_detectors = False


# --------------------------------------------------------------------------- #
# is_local_endpoint — the security fix
# --------------------------------------------------------------------------- #
def test_deceptive_hostnames_are_remote():
    # A prefix-matching implementation trusted these attacker-controlled hosts, which
    # then skipped the gateway entirely. They must be REMOTE.
    for bad in ("http://10.evil.com", "http://192.168.evil.com", "http://172.16.evil.com",
                "http://127.0.0.1.evil.com", "https://localhost.attacker.net",
                "http://100.64.0.1.evil.com"):
        assert eg.is_local_endpoint(bad) is False, bad


def test_real_private_and_loopback_are_local():
    for good in ("http://127.0.0.1:8099/v1", "http://10.0.0.2", "http://192.168.1.10:7788/v1",
                 "http://192.168.0.5", "http://172.16.0.9", "http://[::1]:8080",
                 "http://169.254.1.1"):
        assert eg.is_local_endpoint(good) is True, good


def test_tailscale_cgnat_is_local():
    # ipaddress.is_private does NOT cover 100.64/10 — the explicit check must.
    for ts in ("http://100.100.100.100:11434", "http://100.90.1.2", "http://100.64.0.1"):
        assert eg.is_local_endpoint(ts) is True, ts
    # Tailscale IPv6 ULA (fd7a:...) is covered by is_private.
    assert eg.is_local_endpoint("http://[fd7a:115c:a1e0::1]:7788") is True


def test_cgnat_check_is_not_redundant_with_is_private():
    """Guards the reason the extra branch exists: if stdlib ever covered 100.64/10 the
    branch would be dead code, and if someone deletes it this test fails loudly."""
    import ipaddress
    assert ipaddress.ip_address("100.100.100.100").is_private is False
    assert eg.is_local_endpoint("http://100.100.100.100") is True


def test_allowlisted_hostnames_and_mdns_are_local():
    for h in ("http://localhost:11434/v1", "http://host.wsl.internal:8095/v1",
              "http://host.docker.internal:1234", "http://some-node.local:7788"):
        assert eg.is_local_endpoint(h) is True, h


def test_global_and_cloud_are_remote():
    for r in ("https://api.openai.com/v1", "https://api.groq.com", "http://8.8.8.8",
              "https://api.search.brave.com", "http://1.1.1.1", ""):
        assert eg.is_local_endpoint(r) is False, r


def test_unlisted_fleet_hostname_is_remote_by_default():
    """No DNS resolution is done on purpose (anti-rebinding), so a fleet node that is not
    an IP literal is REMOTE until it is explicitly allow-listed. Fail-closed and correct,
    but it is the first thing a new adopter trips over."""
    for h in ("http://build-node:8000", "http://gpu-box", "http://ollama.lan:11434"):
        assert eg.is_local_endpoint(h) is False, h


def test_env_fleet_hosts_extends_allowlist(monkeypatch):
    monkeypatch.setenv("EGRESS_GUARD_FLEET_HOSTS", "build-node, extra-node")
    assert eg.is_local_endpoint("http://build-node:8000") is True
    assert eg.is_local_endpoint("http://extra-node") is True
    assert eg.is_local_endpoint("http://not-listed-node") is False


def test_env_fleet_hosts_does_not_weaken_ip_parsing(monkeypatch):
    """Adding a fleet host must not re-open the deceptive-hostname hole."""
    monkeypatch.setenv("EGRESS_GUARD_FLEET_HOSTS", "build-node")
    assert eg.is_local_endpoint("http://build-node.evil.com") is False
    assert eg.is_local_endpoint("http://10.evil.com") is False


def test_default_allowlist_ships_no_machine_names():
    """A published allowlist must contain only universally-valid entries — real fleet
    node names belong in EGRESS_GUARD_FLEET_HOSTS, never in source."""
    assert eg._FLEET_HOSTNAMES == frozenset(
        {"localhost", "host.docker.internal", "host.wsl.internal"})


# --------------------------------------------------------------------------- #
# decide() — fail-closed
# --------------------------------------------------------------------------- #
def test_decide_failclosed_on_detector_exception():
    def boom(_):
        raise RuntimeError("detector fault")
    eg.register_classifiers(personal_fn=boom)
    eg.set_mode("enforce")
    allowed, cls = eg.decide("anything at all")
    assert allowed is False
    assert cls == eg.Classification.PERSONAL


def test_unknown_is_policy_dependent_in_enforce():
    """UNKNOWN: ALLOWED under 'block_personal' (the shipped default — otherwise nearly
    all hosted egress dies, since an unmigrated codebase asserts no VERIFIED_PUBLIC),
    DENIED under 'strict'."""
    eg.set_mode("audit")
    assert eg.decide("neutral text")[0] is True          # audit never blocks
    eg.set_mode("enforce")
    eg.set_enforce_policy("block_personal")
    allowed, cls = eg.decide("neutral text")
    assert cls == eg.Classification.UNKNOWN and allowed is True
    eg.set_enforce_policy("strict")
    assert eg.decide("neutral text")[0] is False


def test_leak_classes_still_blocked_under_block_personal():
    """The whole point: the leak this tool was built for — a loop shipping the operator's
    personal profile and recalled transcripts to a hosted provider — must STILL be denied
    under the loosened policy."""
    eg.register_classifiers(identity_terms=("riverstone",))
    eg.set_mode("enforce")
    eg.set_enforce_policy("block_personal")
    assert eg.decide("some notes about riverstone")[0] is False        # PERSONAL
    for c in (eg.Classification.TRANSCRIPT, eg.Classification.FINANCIAL,
              eg.Classification.LOCAL_ONLY):
        env = eg.PrivacyEnvelope(classification=c, source="t")
        assert eg.decide("payload", envelope=env)[0] is False, c
    pub = eg.PrivacyEnvelope(classification=eg.Classification.VERIFIED_PUBLIC, source="t")
    assert eg.decide("public fact", envelope=pub)[0] is True


def test_decide_verified_public_allowed_in_enforce():
    eg.set_mode("enforce")
    env = eg.PrivacyEnvelope(classification=eg.Classification.VERIFIED_PUBLIC, source="test")
    assert eg.decide("public fact", envelope=env)[0] is True


# --------------------------------------------------------------------------- #
# egress_ok() — the single-call preflight
# --------------------------------------------------------------------------- #
def test_egress_ok_binary_local_always_allowed():
    for mode in ("audit", "enforce"):
        eg.set_mode(mode)
        assert eg.egress_ok(kind="binary", provider="http://localhost:11434", source="t") is True


def test_egress_ok_binary_cloud_blocked_only_in_enforce():
    eg.set_mode("audit")
    assert eg.egress_ok(kind="binary", provider="https://api.openai.com", source="stt") is True
    eg.set_mode("enforce")
    assert eg.egress_ok(kind="binary", provider="https://api.openai.com", source="stt") is False


def test_egress_ok_text_personal_blocked_only_in_enforce():
    eg.register_classifiers(identity_terms=("riverstone",))
    payload = "notes about Riverstone's evening"
    eg.set_mode("audit")
    assert eg.egress_ok(payload, provider="https://api.groq.com", source="c") is True
    eg.set_mode("enforce")
    assert eg.egress_ok(payload, provider="https://api.groq.com", source="c") is False


def test_egress_ok_failclosed_on_internal_error():
    # Force an internal error by making decide raise via a broken classifier.
    def boom(_):
        raise RuntimeError("x")
    eg.register_classifiers(personal_fn=boom)
    eg.set_mode("enforce")
    assert eg.egress_ok("text", provider="https://api.groq.com", source="c") is False
    eg.set_mode("audit")
    assert eg.egress_ok("text", provider="https://api.groq.com", source="c") is True


# --------------------------------------------------------------------------- #
# shadow-enforce log field + env mode
# --------------------------------------------------------------------------- #
def test_would_block_field_written():
    eg.register_classifiers(identity_terms=("riverstone",))
    eg.set_mode("audit")  # audit: allowed True, but would_block True for personal
    eg.egress_ok("Riverstone's stuff", provider="https://api.groq.com", source="c")
    with open(eg.AUDIT_PATH, encoding="utf-8") as f:
        rec = json.loads(f.read().strip().splitlines()[-1])
    assert rec["decision"] == "allow"
    assert rec["would_block"] is True
    assert rec["mode"] == "audit"


def test_env_mode_default_and_parse(monkeypatch):
    monkeypatch.delenv("EGRESS_GUARD_MODE", raising=False)
    assert eg._env_mode() == "audit"
    monkeypatch.setenv("EGRESS_GUARD_MODE", "enforce")
    assert eg._env_mode() == "enforce"
    monkeypatch.setenv("EGRESS_GUARD_MODE", "bogus")
    assert eg._env_mode() == "audit"      # unparseable => safe default


def test_env_policy_parse(monkeypatch):
    monkeypatch.delenv("EGRESS_GUARD_POLICY", raising=False)
    assert eg._env_policy() == "block_personal"
    monkeypatch.setenv("EGRESS_GUARD_POLICY", "strict")
    assert eg._env_policy() == "strict"
    monkeypatch.setenv("EGRESS_GUARD_POLICY", "nonsense")
    assert eg._env_policy() == "block_personal"   # malformed never widens the policy


def test_env_policy_accepts_the_documented_alias(monkeypatch):
    monkeypatch.delenv("EGRESS_GUARD_POLICY", raising=False)
    monkeypatch.setenv("EGRESS_GUARD_ENFORCE_POLICY", "strict")
    assert eg._env_policy() == "strict"
    # The primary name wins when both are set.
    monkeypatch.setenv("EGRESS_GUARD_POLICY", "block_personal")
    assert eg._env_policy() == "block_personal"


# --------------------------------------------------------------------------- #
# the unconfigured-gateway footgun
# --------------------------------------------------------------------------- #
def test_detectors_registered_reports_the_real_state():
    assert eg.detectors_registered() is False
    eg.register_classifiers(personal_fn=lambda t: False)
    assert eg.detectors_registered() is True


def test_unconfigured_gateway_warns_once_at_the_entry_points(recwarn):
    """With nothing registered, classify() returns UNKNOWN for everything, which the
    default policy lets through — a gateway that looks like protection and is not. That
    has to be loud, and it has to be said exactly once."""
    eg._warned_no_detectors = False      # conftest latches it closed for other tests
    eg.hosted_reply("x", provider="p", call_fn=lambda p, **k: "ok")
    warned = [w for w in recwarn.list if "no classifiers registered" in str(w.message)]
    assert len(warned) == 1
    eg.hosted_reply("y", provider="p", call_fn=lambda p, **k: "ok")
    warned = [w for w in recwarn.list if "no classifiers registered" in str(w.message)]
    assert len(warned) == 1      # one-shot, not once per call


def test_no_warning_once_detectors_are_registered(recwarn):
    eg._warned_no_detectors = False
    eg.register_classifiers(personal_fn=lambda t: False)
    eg.hosted_reply("x", provider="p", call_fn=lambda p, **k: "ok")
    assert [w for w in recwarn.list if "no classifiers registered" in str(w.message)] == []


# --------------------------------------------------------------------------- #
# audit-path redirection
# --------------------------------------------------------------------------- #
def test_audit_path_setter_round_trips(tmp_path):
    target = str(tmp_path / "elsewhere" / "audit.jsonl")
    eg.set_audit_path(target)
    assert eg.get_audit_path() == target
    eg.note_egress("payload", provider="p")
    assert os.path.exists(target)


def test_setters_reject_bad_values():
    for bad in ("Enforce", "off", ""):
        try:
            eg.set_mode(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("set_mode accepted %r" % bad)
    for bad in ("STRICT", "allow_all", ""):
        try:
            eg.set_enforce_policy(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("set_enforce_policy accepted %r" % bad)


# --------------------------------------------------------------------------- #
# egress_ok_public() — block-personal policy for public-data egress
# --------------------------------------------------------------------------- #
def test_public_unknown_query_allowed_even_in_enforce():
    # A neutral research query is UNKNOWN; the strict policy would deny it, but the
    # public-data policy allows it (only PERSONAL/FINANCIAL are blocked).
    eg.set_mode("enforce")
    assert eg.egress_ok_public("latest local LLM releases", provider="search-api",
                               source="search") is True


def test_public_personal_query_blocked_in_enforce():
    eg.register_classifiers(identity_terms=("riverstone",))
    q = "riverstone home address and phone"
    eg.set_mode("audit")
    assert eg.egress_ok_public(q, provider="search-api", source="search") is True   # audit never blocks
    eg.set_mode("enforce")
    assert eg.egress_ok_public(q, provider="search-api", source="search") is False  # personal leaked into query


def test_public_failclosed_on_error():
    def boom(_):
        raise RuntimeError("x")
    eg.register_classifiers(personal_fn=boom)
    eg.set_mode("enforce")
    assert eg.egress_ok_public("q", provider="search-api", source="s") is False
    eg.set_mode("audit")
    assert eg.egress_ok_public("q", provider="search-api", source="s") is True


# --------------------------------------------------------------------------- #
# bootstrap — standalone classifier registration for separate processes
# --------------------------------------------------------------------------- #
def test_bootstrap_registers_when_none_present(monkeypatch):
    monkeypatch.setenv("EGRESS_GUARD_IDENTITY_TERMS", "testowner")
    boot._registered = False
    eg.set_mode("enforce")
    # Before bootstrap: no classifiers -> the configured identity term is UNKNOWN, and
    # the public policy therefore lets it through.
    assert eg.egress_ok_public("testowner secret notes", provider="search-api", source="s") is True
    boot.ensure_registered()
    # After bootstrap: the identity term now classifies PERSONAL -> blocked.
    assert eg.decide("notes about testowner")[1] == eg.Classification.PERSONAL
    assert eg.egress_ok_public("testowner secret notes", provider="search-api", source="s") is False


def test_bootstrap_identity_terms_are_env_driven_and_empty_by_default(monkeypatch):
    """No operator name is ever shipped in source. With the env var unset, bootstrap
    registers the marker detector and NO identity terms."""
    monkeypatch.delenv("EGRESS_GUARD_IDENTITY_TERMS", raising=False)
    assert boot.identity_terms() == ()
    boot._registered = False
    boot.ensure_registered()
    assert eg._identity_terms == ()
    assert eg._personal_fn is not None      # personal_fn still registers


def test_bootstrap_markers_catch_obvious_personal_content():
    boot._registered = False
    boot.ensure_registered()
    eg.set_mode("enforce")
    assert eg.decide("my ssn is on that form")[1] == eg.Classification.PERSONAL
    assert eg.decide("benchmark results for open models")[1] == eg.Classification.UNKNOWN


def test_bootstrap_extra_markers_extend_the_default_set():
    boot._registered = False
    boot.ensure_registered(extra_markers=("project falcon",))
    assert eg.decide("notes on Project Falcon")[1] == eg.Classification.PERSONAL


def test_bootstrap_does_not_clobber_existing():
    boot._registered = False
    sentinel = lambda _t: False  # a distinct existing personal_fn
    eg.register_classifiers(personal_fn=sentinel, identity_terms=("someoneelse",))
    boot.ensure_registered()
    assert eg._personal_fn is sentinel  # richer/prior registration preserved


def test_bootstrap_is_idempotent():
    boot._registered = False
    boot.ensure_registered()
    first = eg._personal_fn
    boot.ensure_registered()
    assert eg._personal_fn is first


if __name__ == "__main__":
    # Stdlib-only runner: works without pytest. Tests that need a pytest fixture
    # (monkeypatch) take a parameter and are skipped here — run pytest for the full set.
    import tempfile
    eg.AUDIT_PATH = tempfile.mkstemp(suffix="-egress-test.jsonl")[1]
    fns = [v for k, v in sorted(globals().items())
           if k.startswith("test_") and callable(v)]
    passed = skipped = 0
    for fn in fns:
        if inspect.signature(fn).parameters:
            print(f"  SKIP {fn.__name__} (needs a pytest fixture)")
            skipped += 1
            continue
        _reset()
        try:
            fn()
            print(f"  PASS {fn.__name__}")
            passed += 1
        except AssertionError as e:
            print(f"  FAIL {fn.__name__}: {e!r}")
        except Exception as e:
            print(f"  ERROR {fn.__name__}: {type(e).__name__}: {e}")
    print(f"\n{passed} passed, {skipped} skipped, {len(fns) - passed - skipped} failed")
    sys.exit(0 if passed + skipped == len(fns) else 1)
