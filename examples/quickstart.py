"""Wire egress-guard into an application in about twenty lines.

Run it:            python examples/quickstart.py
Then run it again: EGRESS_GUARD_MODE=enforce python examples/quickstart.py

The second run is the point: the same four payloads, and the personal one stops
leaving the process.
"""
import os
import pathlib
import sys

# So the example runs straight from a checkout, before `pip install -e .`.
# The package lives under src/ (src layout), so point at that, not the repo root.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

# Identity terms are the operator's own names, handles or account IDs. They are
# supplied by whoever deploys the tool and are never shipped in source — replace the
# placeholder below with your own, or export EGRESS_GUARD_IDENTITY_TERMS=a,b,c.
os.environ.setdefault("EGRESS_GUARD_IDENTITY_TERMS", "CHANGEME-OWNER-NAME")

from egress_guard import gateway as eg  # noqa: E402

# --- the wiring (this is the whole integration) ------------------------------
# Detectors are INJECTED, not built in: the gateway ships no opinion about what
# "personal" means in your domain. Swap these two for your real ones.
_PERSONAL_CUES = ("my therapist", "my address", "my ssn", "my password")


def looks_personal(text: str) -> bool:
    low = (text or "").lower()
    return any(cue in low for cue in _PERSONAL_CUES)


def looks_financial(text: str) -> bool:
    low = (text or "").lower()
    return "account equity" in low or "p&l" in low


eg.register_classifiers(
    personal_fn=looks_personal,
    financial_fn=looks_financial,
    identity_terms=[t.strip() for t in
                    os.environ["EGRESS_GUARD_IDENTITY_TERMS"].split(",") if t.strip()],
)


def hosted_call(prompt: str, **_kwargs) -> str:
    """Stand-in for your real provider primitive (e.g. `_openai_chat_raw`)."""
    return "[hosted provider answered %d chars]" % len(prompt)


def ask(prompt: str, envelope=None) -> str:
    """Every hosted call goes through here. Refusal returns '' — the same
    'provider failed' contract most call sites already tolerate."""
    return eg.hosted_reply(prompt, provider="example-llm", call_fn=hosted_call,
                           envelope=envelope, source="quickstart.ask")


# --- what that buys you -------------------------------------------------------
if __name__ == "__main__":
    print("mode =", eg.get_mode(), "| enforce policy =", eg.ENFORCE_POLICY)

    # 1. Nothing flagged it, nothing asserted it public -> UNKNOWN (fail-closed:
    #    treated as PERSONAL under the "strict" policy).
    print("plain    ", eg.would_egress("what is the capital of France?"))

    # 2. A personal payload. Note the cue sits in the *history*, not the last line —
    #    the gateway classifies the FULL assembled payload, which is the leak this
    #    tool exists to close.
    leaky = "Conversation so far:\n[user] my therapist said to journal\n[assistant] ok\nuser: why?"
    print("personal ", eg.would_egress(leaky))

    # 3. An identity term anywhere in the payload is personal, case-insensitively.
    print("identity ", eg.would_egress("what is on CHANGEME-OWNER-NAME's calendar?"))

    # 4. VERIFIED_PUBLIC is never INFERRED from the absence of PII hits — a caller
    #    must positively assert it with an envelope, and owns that assertion.
    public = eg.PrivacyEnvelope(classification=eg.Classification.VERIFIED_PUBLIC,
                                source="quickstart", reason="static docs lookup")
    print("asserted ", eg.would_egress("what is the capital of France?", envelope=public))

    print("reply    ", repr(ask(leaky)))  # '' once EGRESS_GUARD_MODE=enforce

    # Endpoint locality is decided from the literal host + an explicit allowlist —
    # never by string prefix, and with no DNS resolution (anti-rebinding).
    for url in ("http://127.0.0.1:11434", "http://100.100.100.100:11434",
                "http://10.evil.com", "https://api.example-provider.com"):
        print("  local? %-34s %s" % (url, eg.is_local_endpoint(url)))
