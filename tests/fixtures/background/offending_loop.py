"""AST fixture: the incident shape — a background loop calling a hosted provider with
no public-context opt-out. Exactly ONE offender, on the hosted_reply_raw line.
"""


def hosted_reply_raw(prompt):
    return ""


def duty_loop():
    while True:
        profile = "operator profile"
        hosted_reply_raw(profile)
