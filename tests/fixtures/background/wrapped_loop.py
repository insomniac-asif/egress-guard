"""AST fixture: the SAME hosted call, correctly routed through the sanctioned opt-out.
Must be CLEAN.
"""
from egress_guard.context import public_context


def hosted_reply_raw(prompt):
    return ""


def price_watch_loop():
    while True:
        with public_context():
            hosted_reply_raw("public market prices")
