"""Sample-project fixture: tier 2 — hostnames allowed ONLY inside named function bodies.

Two hits are inside the allowed functions and must pass; two are outside them (one at
module scope, one in an unlisted helper) and must be reported as violations.
"""

# VIOLATION: module scope is outside every allowed function body.
DEFAULT_BASE = "https://api.groq.com/openai/v1"


def _provider_call_raw(prompt):
    # ALLOWED: the raw primitive whose shim routes through the gateway.
    url = "https://api.groq.com/openai/v1/chat/completions"
    return url, prompt


def web_lookup(query):
    # ALLOWED: query is classified + logged before egress.
    return "https://api.search.brave.com/res/v1/web/search?q=" + query


def _unlisted_helper(prompt):
    # VIOLATION: a new function quietly pasting a provider hostname.
    return "https://api.mistral.ai/v1/chat/completions"
