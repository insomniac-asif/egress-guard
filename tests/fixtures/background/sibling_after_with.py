"""AST fixture: the opt-out must NOT leak to siblings after the with-block closes.

The first call is inside `with public_context():` and is clean. The second, at the same
indentation as the with-statement, is OUTSIDE it and MUST be flagged. Exactly ONE
offender — this is the case a naive visitor with a boolean instance attribute gets wrong.
"""
from egress_guard.context import public_context


def hosted_reply_raw(prompt):
    return ""


def rotation_worker():
    while True:
        with public_context():
            hosted_reply_raw("public market prices")
        hosted_reply_raw("the operator's personal digest")
