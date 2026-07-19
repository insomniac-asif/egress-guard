"""AST fixture: a banned call used to BUILD the context manager runs BEFORE the opt-out
takes effect, so it must still be flagged. Exactly ONE offender.

    with public_context(hosted_reply_raw(...)):   # <- the call already egressed

This was a real gap: descending straight into the with-body skipped `context_expr`
entirely, making the call invisible to the scanner.
"""
from egress_guard.context import public_context


def hosted_reply_raw(prompt):
    return ""


def harvest_cron():
    while True:
        with public_context(hosted_reply_raw("payload built before the opt-out")):
            pass
