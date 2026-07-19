"""AST fixture: the opt-out flag must PROPAGATE into nested with-blocks. Must be CLEAN.

Also covers async: `async with public_context()` inside an async worker.
"""
from egress_guard.context import public_context


def hosted_reply_raw(prompt):
    return ""


def refresh_loop():
    with public_context():
        with open("/dev/null") as handle:
            hosted_reply_raw("public text " + str(handle))


async def poll_worker():
    with public_context():
        for _ in range(3):
            if True:
                hosted_reply_raw("public text")
