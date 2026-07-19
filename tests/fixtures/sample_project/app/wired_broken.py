"""Sample-project fixture: a file that WAS routed through the gateway and whose gate a
refactor dropped. It has no provider hostname left, so the hostname scan sees nothing —
only the wired-files regression check catches the reopened path.
"""


def transcribe(endpoint):
    return {"endpoint": endpoint}
