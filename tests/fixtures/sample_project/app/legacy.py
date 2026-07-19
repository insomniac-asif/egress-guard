"""Sample-project fixture: a pre-existing, non-egress hostname use (a classification map)
that predates the gateway. Warn-only until it is migrated — never a hard failure.
"""

PROVIDER_NAMES = {
    "https://api.mistral.ai": "mistral",
}
