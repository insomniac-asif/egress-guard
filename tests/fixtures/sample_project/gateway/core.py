"""Sample-project fixture: the module that OWNS egress (tier 1, unconditional).

Provider hostnames are expected here — this is the choke point itself.
"""

PROVIDER_BASE = "https://api.groq.com/openai/v1"


def hosted_reply(prompt, call_fn):
    return call_fn(prompt)
