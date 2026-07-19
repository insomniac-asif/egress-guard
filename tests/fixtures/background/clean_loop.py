"""AST fixture: a background loop that only reaches a LOCAL provider. Must be CLEAN.

Never imported — the scanner parses it, it never runs, and it makes no network call.
"""


def local_reply(prompt):
    return ""


def digest_loop():
    while True:
        local_reply("summarize today")
