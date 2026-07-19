"""Sample-project fixture: a file the wiring pass routed through the gateway, and which
still calls it. The wired-files regression check must be satisfied.
"""
from egress_guard.gateway import egress_ok


def transcribe(endpoint):
    return egress_ok(kind="binary", provider=endpoint, source="app.wired_ok")
