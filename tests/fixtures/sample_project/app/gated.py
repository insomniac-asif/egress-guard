"""Sample-project fixture: a file that routes through the gateway, so its hostname sits
behind the choke point. Must be CLEAN.
"""
from egress_guard.gateway import egress_ok


def search(query):
    if not egress_ok(query, provider="search-api", source="app.gated"):
        return ""
    return "https://api.search.brave.com/res/v1/web/search?q=" + query
