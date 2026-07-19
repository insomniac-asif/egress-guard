"""egress_guard/contrib/local_fallback.py — answer a refused turn from a LOCAL model.

Design intent: "everything personal defaults LOCAL". In enforce mode, a chat application
whose turns routinely carry personal content will see the gateway refuse on the normal
path. Returning a bare error would turn ordinary chat into a failure; instead the host
can answer the SAME turn from a local model and stream it normally.

THE SAFETY PROPERTY, and the reason this lives in the guard rather than in the host: a
"local fallback" target must ITSELF satisfy is_local_endpoint(). A misconfigured or
attacker-supplied fallback URL would forward the exact payload the gateway just refused
— which is the leak this whole subsystem exists to prevent. There is no hardcoded model
name and no hardcoded remote default: if nothing local resolves, this returns None and
the caller emits the original denial.
"""
from __future__ import annotations

import os
from typing import Callable, Dict, Optional, Tuple

from .. import gateway as _eg

Target = Tuple[str, str, Dict]

ENV_URL = "EGRESS_GUARD_LOCAL_FALLBACK_URL"
ENV_MODEL = "EGRESS_GUARD_LOCAL_FALLBACK_MODEL"


def is_acceptable_target(url: Optional[str]) -> bool:
    """A fallback target is acceptable only if the gateway itself calls it local."""
    return bool(url) and _eg.is_local_endpoint(url)


def resolve_local_fallback_target(
        *, resolver: Optional[Callable[[], Optional[Target]]] = None) -> Optional[Target]:
    """Resolve (url, model, headers) for the LOCAL model that answers a turn the gateway
    refused to send to a hosted provider.

    Resolution order — prefer real configuration over hardcoding:
      1. EGRESS_GUARD_LOCAL_FALLBACK_URL / EGRESS_GUARD_LOCAL_FALLBACK_MODEL env override.
      2. An injected `resolver()` returning (url, model, headers) — this is where a host
         plugs in its own endpoint registry / DB lookup, without this module importing it.

    Every candidate is gated by is_acceptable_target(); a non-local candidate is DROPPED,
    never returned. Returns None when nothing local resolves.
    """
    env_url = (os.environ.get(ENV_URL) or "").strip()
    env_model = (os.environ.get(ENV_MODEL) or "").strip()

    if env_url and is_acceptable_target(env_url) and env_model:
        return (env_url, env_model, {})

    if resolver is not None:
        try:
            got = resolver()
        except Exception:
            got = None
        if got:
            url, model, headers = got
            if is_acceptable_target(url) and model:
                # An env model still wins over the resolver's, if one is set.
                return (url, env_model or model, headers or {})

    return None
