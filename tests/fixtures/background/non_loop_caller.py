"""AST fixture documenting a KNOWN LIMIT: the scanner only inspects functions that look
like background entrypoints (name hint or literal `while True:`). A hosted call from an
ordinary request-path function is NOT flagged here — the request path is covered by the
gateway itself, not by this linter. Must be CLEAN under the default hints.
"""


def hosted_reply_raw(prompt):
    return ""


def handle_request(prompt):
    return hosted_reply_raw(prompt)
