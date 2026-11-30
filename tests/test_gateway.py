"""Offline unit tests for the gateway choke point (egress_guard/gateway.py).

Fully hermetic: injects fake detectors, no host app, no network, no model. Proves the
classifier taxonomy, the FULL-payload leak fix, fail-closed semantics, the audit/enforce
modes, and hash-only logging. A live end-to-end probe against a running host application
is a separate, supervised step outside this suite.
"""
import asyncio
import hashlib
import importlib.util
import json
import os
import sys

import pytest

# Load the module by file path before importing the package — it is pure stdlib, so
# this proves the gateway needs no package machinery or host package __init__.
# In normal use it is imported as `from egress_guard import gateway`.
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "egress_gateway_bypath", os.path.join(_ROOT, "src", "egress_guard", "gateway.py"))
eg = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = eg  # let @dataclass/typing resolve the module during exec
_spec.loader.exec_module(eg)

# Also exercise the entry points exported by the package, as real callers use them.
import egress_guard as public_api
from egress_guard import gateway as package_gateway

# An invisible-separator-wrapped sentinel the host app injects into personal context.
# The U+2063 wrapping is load-bearing: matching is byte-exact, never normalized.
MARK = "⁣EGRESS-GUARD-PERSONAL⁣"

# Module state is reset before every test by the autouse fixture in conftest.py.


def _recorder():
    calls = []

    def fn(prompt, **kw):
        calls.append((prompt, kw))
        return "HOSTED_ANSWER"

    fn.calls = calls
    return fn


@pytest.fixture
def privacy_context():
    from egress_guard import context

    token = context.PERSONAL_TURN.set(False)
    try:
        yield context
    finally:
        context.PERSONAL_TURN.reset(token)


# --- positive path -------------------------------------------------------- #
def test_verified_public_is_allowed_and_calls_provider():
    eg.set_mode("enforce")
    rec = _recorder()
    env = eg.PrivacyEnvelope(eg.Classification.VERIFIED_PUBLIC, source="web_search")
    out = eg.hosted_reply("weather in NYC tomorrow?", provider="hosted-llm", call_fn=rec, envelope=env)
    assert out == "HOSTED_ANSWER"
    assert len(rec.calls) == 1


def test_verified_public_only_via_explicit_envelope_not_inference():
    # benign-looking text with NO envelope must NOT be inferred public -> UNKNOWN
    allowed, cls = eg.would_egress("a perfectly ordinary sentence about nothing")
    assert cls == eg.Classification.UNKNOWN
    # Hosted egress requires a public assertion even under the default policy.
    eg.set_mode("enforce")
    assert eg.would_egress("a perfectly ordinary sentence about nothing")[0] is False


# --- THE leak fix: classify the FULL payload, not the current message ----- #
def test_personal_history_in_payload_blocks_even_when_current_msg_is_why():
    eg.set_mode("enforce")
    eg.register_classifiers(personal_fn=lambda t: "divorce" in t.lower())
    rec = _recorder()
    payload = ("You are the assistant.\nConversation so far:\n"
               "[user] my divorce is wrecking me\n[assistant] i'm here for you\n"
               "user: why?")
    allowed, cls = eg.would_egress(payload)
    assert cls == eg.Classification.PERSONAL
    out = eg.hosted_reply(payload, provider="hosted-llm", call_fn=rec)
    assert out == "" and rec.calls == []


def test_current_message_alone_would_not_flag_proving_the_old_bug():
    # 'why?' on its own carries zero personal signal — the exact hole the gateway closes
    eg.register_classifiers(personal_fn=lambda t: "divorce" in t.lower())
    _, cls = eg.would_egress("why?")
    assert cls == eg.Classification.UNKNOWN


# --- personal signals ----------------------------------------------------- #
def test_byte_exact_personal_mark_blocks():
    eg.set_mode("enforce")
    eg.register_classifiers(personal_mark=MARK)
    rec = _recorder()
    out = eg.hosted_reply("system prompt\n" + MARK + "\nuser text", provider="hosted-llm", call_fn=rec)
    assert out == "" and rec.calls == []


def test_mark_matched_without_normalization():
    # the U+2063 separators must be matched byte-exact; a stripped variant must NOT match
    eg.register_classifiers(personal_mark=MARK)
    _, cls_exact = eg.would_egress("x " + MARK + " y")
    _, cls_stripped = eg.would_egress("x EGRESS-GUARD-PERSONAL y")
    assert cls_exact == eg.Classification.PERSONAL
    assert cls_stripped == eg.Classification.UNKNOWN


def test_personal_turn_vetoes_benign_text():
    eg.set_mode("enforce")
    eg.register_classifiers(personal_turn_get=lambda: True)
    rec = _recorder()
    out = eg.hosted_reply("summarize this public news article", provider="hosted-llm", call_fn=rec)
    assert out == "" and rec.calls == []


def test_identity_terms_flag_personal():
    eg.set_mode("enforce")
    # identity_terms are configured by the host app; the second entry models an opaque
    # account ID. Matching is case-insensitive and substring-based.
    eg.register_classifiers(identity_terms=("Riverstone", "000000000000000000"))
    rec = _recorder()
    out = eg.hosted_reply("what's on RIVERSTONE's calendar today", provider="hosted-llm", call_fn=rec)
    assert out == "" and rec.calls == []


def test_identity_term_account_id_flags_personal():
    eg.set_mode("enforce")
    eg.register_classifiers(identity_terms=("Riverstone", "000000000000000000"))
    _, cls = eg.would_egress("lookup account 000000000000000000 please")
    assert cls == eg.Classification.PERSONAL


# --- financial ------------------------------------------------------------ #
def test_financial_routes_local_in_enforce():
    eg.set_mode("enforce")
    eg.register_classifiers(financial_fn=lambda t: "equity" in t.lower() or "p&l" in t.lower())
    rec = _recorder()
    out = eg.hosted_reply("account equity 12,345 - combined P&L +1.0k", provider="hosted-llm", call_fn=rec)
    assert out == "" and rec.calls == []
    assert eg.would_egress("account equity 12,345")[1] == eg.Classification.FINANCIAL


# --- fail-closed ---------------------------------------------------------- #
def test_unknown_is_denied_in_enforce_under_strict_policy():
    # An unconfigured gateway must also refuse UNKNOWN at the hosted boundary.
    eg.set_enforce_policy("strict")
    eg.set_mode("enforce")
    rec = _recorder()
    out = eg.hosted_reply("no detectors registered, benign text", provider="hosted-llm", call_fn=rec)
    assert out == "" and rec.calls == []


@pytest.mark.parametrize("classification", [None, eg.Classification.UNKNOWN],
                         ids=["missing-envelope", "unknown-envelope"])
@pytest.mark.parametrize("setting, policy", [
    pytest.param("strict", "strict", id="strict"),
    pytest.param("block_personal", "block_personal", id="block-personal"),
    pytest.param(None, "block_personal", id="missing-policy"),
    pytest.param("unsupported", "block_personal", id="unknown-policy"),
])
def test_unclassified_payload_cannot_reach_hosted_transport(monkeypatch, classification,
                                                         setting, policy):
    if setting is not None:
        monkeypatch.setenv("EGRESS_GUARD_POLICY", setting)
    eg.set_enforce_policy(eg._env_policy())
    eg.set_mode("enforce")
    eg.register_classifiers(personal_fn=lambda text: "private-canary" in text,
                            financial_fn=lambda _: False)
    assert eg.get_enforce_policy() == policy
    envelope = (None if classification is None
                else eg.PrivacyEnvelope(classification, source="synthetic"))
    payload = "synthetic unclassified payload"
    rec = _recorder()

    out = eg.hosted_reply(payload, provider="fake-hosted", call_fn=rec, envelope=envelope)
    assert out == "" and rec.calls == []
    assert eg.would_egress(payload, envelope=envelope) == (False, eg.Classification.UNKNOWN)
    assert eg.hosted_reply("private-canary", provider="fake-hosted", call_fn=rec) == ""
    assert rec.calls == []

    # A positive public assertion must still reach the same fake transport in every policy.
    public = eg.PrivacyEnvelope(eg.Classification.VERIFIED_PUBLIC, source="synthetic")
    assert eg.hosted_reply(payload, provider="fake-hosted", call_fn=rec,
                           envelope=public) == "HOSTED_ANSWER"
    assert rec.calls == [(payload, {})]
    with open(eg.AUDIT_PATH, encoding="utf-8") as f:
        records = [json.loads(line) for line in f]
    assert [r["classification"] for r in records] == ["unknown", "personal", "verified_public"]
    assert [r["decision"] for r in records] == ["deny", "deny", "allow"]
    assert [r["would_block"] for r in records] == [True, True, False]


@pytest.mark.parametrize("classification", [None, public_api.Classification.UNKNOWN],
                         ids=["missing-envelope", "unknown-envelope"])
@pytest.mark.parametrize("setting, policy", [
    pytest.param("strict", "strict", id="strict"),
    pytest.param("block_personal", "block_personal", id="block-personal"),
    pytest.param(None, "block_personal", id="missing-policy"),
    pytest.param("unsupported", "block_personal", id="unknown-policy"),
])
def test_exported_egress_ok_requires_public_before_hosted_transport(monkeypatch, classification,
                                                                  setting, policy):
    if setting is not None:
        monkeypatch.setenv("EGRESS_GUARD_POLICY", setting)
    public_api.set_enforce_policy(package_gateway._env_policy())
    public_api.set_mode("enforce")
    public_api.register_classifiers(personal_fn=lambda text: "private-canary" in text,
                                    financial_fn=lambda _: False)
    assert public_api.get_enforce_policy() == policy
    envelope = (None if classification is None
                else public_api.PrivacyEnvelope(classification, source="synthetic"))
    payload = "synthetic unclassified payload"
    rec = _recorder()

    if public_api.egress_ok(payload, provider="fake-hosted", envelope=envelope):
        rec(payload)
    assert rec.calls == []
    if public_api.egress_ok("private-canary", provider="fake-hosted"):
        rec("private-canary")
    assert rec.calls == []

    public = public_api.PrivacyEnvelope(public_api.Classification.VERIFIED_PUBLIC,
                                        source="synthetic")
    if public_api.egress_ok(payload, provider="fake-hosted", envelope=public):
        rec(payload)
    assert rec.calls == [(payload, {})]
    with open(public_api.get_audit_path(), encoding="utf-8") as f:
        records = [json.loads(line) for line in f]
    assert [r["classification"] for r in records] == ["unknown", "personal", "verified_public"]
    assert [r["decision"] for r in records] == ["deny", "deny", "allow"]
    assert [r["would_block"] for r in records] == [True, True, False]
    assert [r["policy"] for r in records] == ["hosted"] * 3


@pytest.mark.parametrize("policy", ["strict", "block_personal"])
def test_exported_public_preflight_keeps_unknown_queries_allowed(policy):
    public_api.set_mode("enforce")
    public_api.set_enforce_policy(policy)
    public_api.register_classifiers(personal_fn=lambda text: "private-canary" in text,
                                    financial_fn=lambda _: False)
    rec = _recorder()
    for payload in ("synthetic public weather query", "private-canary"):
        if public_api.egress_ok_public(payload, provider="fake-search"):
            rec(payload)
    assert rec.calls == [("synthetic public weather query", {})]
    with open(public_api.get_audit_path(), encoding="utf-8") as f:
        records = [json.loads(line) for line in f]
    assert [r["classification"] for r in records] == ["unknown", "personal"]
    assert [r["decision"] for r in records] == ["allow", "deny"]
    assert [r["would_block"] for r in records] == [False, True]
    assert [r["policy"] for r in records] == ["public"] * 2


def test_detector_exception_fails_closed_to_personal():
    eg.set_mode("enforce")

    def boom(_t):
        raise RuntimeError("classifier crashed")

    eg.register_classifiers(personal_fn=boom)
    rec = _recorder()
    out = eg.hosted_reply("anything at all", provider="hosted-llm", call_fn=rec)
    assert out == "" and rec.calls == []


def test_personal_turn_getter_exception_fails_closed():
    eg.set_mode("enforce")

    def boom():
        raise RuntimeError("contextvar broken")

    eg.register_classifiers(personal_turn_get=boom)
    assert eg.would_egress("x")[1] == eg.Classification.PERSONAL


def test_financial_detector_exception_fails_closed_to_personal():
    eg.set_mode("enforce")

    def boom(_t):
        raise RuntimeError("financial detector crashed")

    eg.register_classifiers(financial_fn=boom)
    assert eg.would_egress("x")[1] == eg.Classification.PERSONAL


# --- nested request/background context ------------------------------------ #
def test_nested_contexts_restore_privacy_and_refuse_personal(privacy_context):
    eg.set_mode("enforce")
    # public_context clears the turn flag; it does not assert VERIFIED_PUBLIC.
    eg.set_enforce_policy("block_personal")
    eg.register_classifiers(personal_turn_get=privacy_context.is_personal_turn,
                            personal_fn=lambda text: "private-canary" in text)
    payload = "synthetic public weather query"
    public = eg.PrivacyEnvelope(eg.Classification.VERIFIED_PUBLIC, source="synthetic")
    rec = _recorder()

    with privacy_context.background_privacy():
        assert eg.would_egress(payload) == (False, eg.Classification.PERSONAL)
        assert eg.hosted_reply(payload, provider="fake-hosted", call_fn=rec) == ""
        with privacy_context.public_context():
            assert eg.would_egress(payload) == (False, eg.Classification.UNKNOWN)
            assert eg.hosted_reply(payload, provider="fake-hosted", call_fn=rec) == ""
            assert eg.hosted_reply(payload, provider="fake-hosted", call_fn=rec,
                                   envelope=public) == "HOSTED_ANSWER"
            assert eg.hosted_reply("private-canary", provider="fake-hosted", call_fn=rec) == ""
            with privacy_context.background_privacy():
                assert eg.would_egress(payload) == (False, eg.Classification.PERSONAL)
                assert eg.hosted_reply(payload, provider="fake-hosted", call_fn=rec) == ""
            assert privacy_context.is_personal_turn() is False
            assert eg.hosted_reply(payload, provider="fake-hosted", call_fn=rec,
                                   envelope=public) == "HOSTED_ANSWER"
        assert eg.would_egress(payload) == (False, eg.Classification.PERSONAL)
        assert eg.hosted_reply(payload, provider="fake-hosted", call_fn=rec) == ""
    assert privacy_context.is_personal_turn() is False
    assert rec.calls == [(payload, {}), (payload, {})]


def test_context_cleanup_survives_transport_and_task_exceptions(privacy_context):
    eg.set_mode("enforce")
    eg.set_enforce_policy("block_personal")
    eg.register_classifiers(personal_turn_get=privacy_context.is_personal_turn)
    payload = "synthetic public weather query"
    public = eg.PrivacyEnvelope(eg.Classification.VERIFIED_PUBLIC, source="synthetic")
    attempts = []
    rec = _recorder()

    def boom(prompt):
        attempts.append(prompt)
        raise RuntimeError("synthetic transport failure")

    with pytest.raises(RuntimeError, match="synthetic task failure"):
        with privacy_context.background_privacy():
            with pytest.raises(RuntimeError, match="synthetic transport failure"):
                with privacy_context.public_context():
                    with privacy_context.public_context():
                        eg.hosted_reply(payload, provider="fake-hosted", call_fn=boom,
                                        envelope=public)
            assert privacy_context.is_personal_turn() is True
            assert eg.hosted_reply(payload, provider="fake-hosted", call_fn=rec) == ""
            assert rec.calls == []
            raise RuntimeError("synthetic task failure")
    assert privacy_context.is_personal_turn() is False
    assert attempts == [payload]
    assert eg.hosted_reply(payload, provider="fake-hosted", call_fn=rec) == ""
    assert eg.hosted_reply(payload, provider="fake-hosted", call_fn=rec,
                           envelope=public) == "HOSTED_ANSWER"
    assert rec.calls == [(payload, {})]


def test_child_task_inherits_privacy_without_clearing_parent(privacy_context):
    eg.set_mode("enforce")
    eg.set_enforce_policy("block_personal")
    eg.register_classifiers(personal_turn_get=privacy_context.is_personal_turn)
    payload = "synthetic public weather query"
    public = eg.PrivacyEnvelope(eg.Classification.VERIFIED_PUBLIC, source="synthetic")
    rec = _recorder()

    async def child():
        assert privacy_context.is_personal_turn() is True
        assert eg.hosted_reply(payload, provider="fake-hosted", call_fn=rec) == ""
        with privacy_context.public_context():
            await asyncio.sleep(0)
            assert eg.hosted_reply(payload, provider="fake-hosted", call_fn=rec) == ""
            assert eg.hosted_reply(payload, provider="fake-hosted", call_fn=rec,
                                   envelope=public) == "HOSTED_ANSWER"
        assert privacy_context.is_personal_turn() is True

    async def parent():
        with privacy_context.background_privacy():
            task = asyncio.create_task(child())
            await asyncio.sleep(0)  # child has opted out in its own context
            assert privacy_context.is_personal_turn() is True
            assert eg.hosted_reply(payload, provider="fake-hosted", call_fn=rec) == ""
            await task
            assert privacy_context.is_personal_turn() is True

    asyncio.run(parent())
    assert privacy_context.is_personal_turn() is False
    assert rec.calls == [(payload, {})]


def test_child_created_in_public_context_cannot_egress_after_parent_exits(privacy_context):
    eg.set_mode("enforce")
    eg.set_enforce_policy("block_personal")
    eg.register_classifiers(personal_turn_get=privacy_context.is_personal_turn,
                            personal_fn=lambda text: "private-canary" in text)
    payload = "synthetic unclassified child payload"
    public = eg.PrivacyEnvelope(eg.Classification.VERIFIED_PUBLIC, source="synthetic")
    rec = _recorder()

    async def parent():
        release = asyncio.Event()

        async def child():
            await release.wait()
            # ContextVars copy the parent's opt-out when this task is created.
            # That copied flag must never authorize an unclassified hosted call.
            assert eg.hosted_reply(payload, provider="fake-hosted", call_fn=rec) == ""
            assert eg.would_egress(payload)[0] is False
            if eg.egress_ok(payload, provider="fake-hosted"):
                rec(payload)
            assert eg.hosted_reply("private-canary", provider="fake-hosted", call_fn=rec) == ""
            assert rec.calls == []
            with privacy_context.public_context():
                assert eg.hosted_reply(payload, provider="fake-hosted", call_fn=rec,
                                       envelope=public) == "HOSTED_ANSWER"

        with privacy_context.background_privacy():
            with privacy_context.public_context():
                task = asyncio.create_task(child())
            assert privacy_context.is_personal_turn() is True
            release.set()
            await task
            assert privacy_context.is_personal_turn() is True
        assert privacy_context.is_personal_turn() is False

    asyncio.run(parent())
    assert privacy_context.is_personal_turn() is False
    assert rec.calls == [(payload, {})]


# --- refusal contract ----------------------------------------------------- #
def test_refusal_returns_empty_string_by_default():
    eg.set_mode("enforce")
    eg.register_classifiers(personal_fn=lambda t: True)
    assert eg.hosted_reply("p", provider="hosted-llm", call_fn=lambda *a, **k: "X") == ""


def test_on_refuse_override_lets_host_pick_its_own_sentinel():
    """'' is the least invasive default, but a host whose callers do not treat '' as
    'provider failed' must be able to choose something else."""
    eg.set_mode("enforce")
    eg.register_classifiers(personal_fn=lambda t: True)
    got = eg.hosted_reply("p", provider="hosted-llm", call_fn=lambda *a, **k: "X",
                          on_refuse="__REFUSED__")
    assert got == "__REFUSED__"


# --- audit mode = zero behavior change ------------------------------------ #
def test_audit_mode_passes_personal_through_but_logs_deny():
    eg.set_mode("audit")
    eg.register_classifiers(personal_fn=lambda t: True)  # everything is personal
    rec = _recorder()
    out = eg.hosted_reply("would-be-personal", provider="hosted-llm", call_fn=rec)
    assert out == "HOSTED_ANSWER"          # STILL called — no behavior change
    assert len(rec.calls) == 1
    with open(eg.AUDIT_PATH, encoding="utf-8") as f:
        log = f.read()
    assert '"classification": "personal"' in log
    assert '"decision": "allow"' in log     # audit allows; the label records the risk


def test_audit_unknown_passes_but_records_hosted_refusal():
    eg.set_mode("audit")
    eg.set_enforce_policy("block_personal")
    eg.register_classifiers(personal_fn=lambda _: False, financial_fn=lambda _: False)
    payload = "synthetic unclassified payload"
    rec = _recorder()

    assert eg.would_egress(payload) == (True, eg.Classification.UNKNOWN)
    assert eg.hosted_reply(payload, provider="fake-hosted", call_fn=rec) == "HOSTED_ANSWER"
    assert rec.calls == [(payload, {})]
    with open(eg.AUDIT_PATH, encoding="utf-8") as f:
        record = json.loads(f.read())
    assert record["classification"] == "unknown"
    assert record["decision"] == "allow"
    assert record["would_block"] is True


def test_exported_egress_ok_audit_unknown_records_hosted_refusal():
    public_api.set_mode("audit")
    public_api.set_enforce_policy("block_personal")
    public_api.register_classifiers(personal_fn=lambda _: False, financial_fn=lambda _: False)
    payload = "synthetic unclassified payload"
    rec = _recorder()

    if public_api.egress_ok(payload, provider="fake-hosted"):
        rec(payload)
    assert rec.calls == [(payload, {})]
    with open(public_api.get_audit_path(), encoding="utf-8") as f:
        record = json.loads(f.read())
    assert record["classification"] == "unknown"
    assert record["decision"] == "allow"
    assert record["would_block"] is True
    assert record["policy"] == "hosted"


# --- audit log is hash-only ----------------------------------------------- #
def test_audit_log_records_hash_not_content():
    eg.set_mode("audit")
    canary = "SECRET-CANARY-do-not-log-this-payload"
    eg.hosted_reply(canary, provider="hosted-llm", call_fn=lambda p, **k: "ok")
    with open(eg.AUDIT_PATH, encoding="utf-8") as f:
        log = f.read()
    assert canary not in log                                   # never content
    assert hashlib.sha256(canary.encode()).hexdigest() in log  # only the hash
    assert '"len":' in log and '"sha256":' in log


def test_no_payload_substring_reaches_the_log_on_any_path():
    """The hash-only property is what makes the audit log itself publishable, so prove it
    across every entry point that writes a line — not just hosted_reply."""
    eg.set_mode("audit")
    canary = "CANARY-PAYLOAD-SUBSTRING-MUST-NEVER-BE-LOGGED"
    eg.hosted_reply(canary, provider="p", call_fn=lambda p, **k: "ok")
    eg.note_egress(canary, provider="p")
    eg.audit_only(canary, provider="p")
    eg.egress_ok(canary, provider="p")
    eg.egress_ok_public(canary, provider="p")
    with open(eg.AUDIT_PATH, encoding="utf-8") as f:
        log = f.read()
    assert len(log.strip().splitlines()) == 5
    for chunk in (canary, "CANARY", "SUBSTRING"):
        assert chunk not in log


# --- call kwargs pass through --------------------------------------------- #
def test_call_kwargs_forwarded_to_provider():
    eg.set_mode("enforce")
    env = eg.PrivacyEnvelope(eg.Classification.VERIFIED_PUBLIC, source="x")
    rec = _recorder()
    eg.hosted_reply("public q", provider="hosted-llm", call_fn=rec, envelope=env,
                    model="some-chat-model", max_tokens=200)
    assert rec.calls[0][1] == {"model": "some-chat-model", "max_tokens": 200}


# --- note_egress (search-query preflight) --------------------------------- #
def test_note_egress_audit_allows_and_logs():
    eg.set_mode("audit")
    eg.register_classifiers(personal_fn=lambda t: "divorce" in t.lower())
    allowed, cls = eg.note_egress("the divorce query", provider="search-api", source="web_lookup")
    assert allowed is True                          # audit never blocks
    assert cls == eg.Classification.PERSONAL
    with open(eg.AUDIT_PATH, encoding="utf-8") as f:
        assert '"provider": "search-api"' in f.read()


def test_note_egress_enforce_blocks_personal():
    eg.set_mode("enforce")
    eg.register_classifiers(personal_fn=lambda t: "divorce" in t.lower())
    allowed, cls = eg.note_egress("the divorce query", provider="search-api")
    assert allowed is False and cls == eg.Classification.PERSONAL


def test_note_egress_enforce_allows_verified_public():
    eg.set_mode("enforce")
    env = eg.PrivacyEnvelope(eg.Classification.VERIFIED_PUBLIC, source="x")
    allowed, cls = eg.note_egress("weather tomorrow", provider="search-api", envelope=env)
    assert allowed is True and cls == eg.Classification.VERIFIED_PUBLIC


# --- audit_only (streaming preflight — never blocks) ---------------------- #
def test_audit_only_never_blocks_even_in_enforce():
    eg.set_mode("enforce")
    eg.register_classifiers(personal_fn=lambda t: True)
    cls = eg.audit_only("personal stream payload", provider="hosted-llm", source="streaming.preflight")
    assert cls == eg.Classification.PERSONAL         # classified as personal...
    with open(eg.AUDIT_PATH, encoding="utf-8") as f:
        assert '"decision": "allow"' in f.read()     # ...but logged allow (pass-through)


def test_audit_only_never_raises_on_classifier_fault():
    def boom(_t):
        raise RuntimeError("classifier down")
    eg.register_classifiers(personal_fn=boom)
    cls = eg.audit_only("x", provider="hosted-llm")
    assert cls == eg.Classification.PERSONAL         # fail-closed label, no exception


# --- sticky session taint ------------------------------------------------- #
def test_new_session_not_sticky():
    assert eg.is_sticky("sess-1") is False
    assert eg.is_sticky("") is False
    assert eg.is_sticky(None) is False


def test_mark_personal_makes_sticky():
    eg.mark_personal("sess-1")
    assert eg.is_sticky("sess-1") is True


def test_why_followup_stays_sticky_after_a_few_neutral_turns():
    # THE leak scenario: personal turn, then several benign follow-ups still route local
    eg.mark_personal("sess-1")  # turn 1 = personal
    for _ in range(5):          # "why?", "go on", "and?", ...
        assert eg.is_sticky("sess-1") is True
        eg.tick_session("sess-1", personal=False)
    assert eg.is_sticky("sess-1") is True  # window is 8, TTL still holds


def test_sticky_clears_after_window_and_ttl_lapse():
    now = [1000.0]
    eg._clock = lambda: now[0]
    eg.mark_personal("sess-1", turns=3, ttl_s=100)
    for _ in range(3):
        eg.tick_session("sess-1", personal=False)   # exhaust the 3-turn window
    now[0] = 1101.0                                  # advance past the 100s TTL
    eg.tick_session("sess-1", personal=False)        # this tick clears it
    assert eg.is_sticky("sess-1") is False


def test_ttl_holds_sticky_even_after_window_exhausted():
    now = [1000.0]
    eg._clock = lambda: now[0]
    eg.mark_personal("sess-1", turns=2, ttl_s=1800)
    for _ in range(5):
        eg.tick_session("sess-1", personal=False)   # window gone...
    assert eg.is_sticky("sess-1") is True            # ...but TTL still holds (30 min)


def test_personal_turn_remarks_the_session():
    eg.mark_personal("sess-1", turns=1, ttl_s=1)
    eg.tick_session("sess-1", personal=False)        # window -> 0
    eg.tick_session("sess-1", personal=True)         # a new personal turn re-marks
    assert eg.is_sticky("sess-1") is True


def test_clear_sticky():
    eg.mark_personal("sess-1")
    eg.clear_sticky("sess-1")
    assert eg.is_sticky("sess-1") is False


def test_sessions_are_independent():
    eg.mark_personal("sess-A")
    assert eg.is_sticky("sess-A") is True
    assert eg.is_sticky("sess-B") is False
