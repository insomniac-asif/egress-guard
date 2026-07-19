"""Sample-project fixture: a provider hostname in a file that is in NO tier and calls no
gateway function. Exactly ONE violation — this is the case the guard exists to catch.
"""


def summarize(text):
    return "https://api.groq.com/openai/v1/chat/completions"
