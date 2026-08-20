<div align="center">

# egress-guard

**A policy gateway that decides whether an outbound payload may reach a hosted LLM or search provider. Stdlib only, fail-closed.**

![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-DC143C)
![Tests](https://img.shields.io/badge/tests-141-DC143C)
![Runtime dependencies](https://img.shields.io/badge/runtime_deps-stdlib_only-DC143C)
![License: MIT](https://img.shields.io/badge/license-MIT-DC143C)

</div>

LLM agents leak personal data to hosted APIs — not usually through the prompt you are looking at, but through the conversation history, memory block, or user profile that gets stapled onto it before it goes out. The leak is typically invisible, because it happens inside a background loop that never touches the request path where your privacy checks live.

`egress-guard` sits at the single choke point where payloads leave for a hosted provider, classifies the **whole assembled payload** at wire time, and refuses anything that is not positively asserted public. No runtime dependencies, fail-closed by construction.

---

## Why this exists

I wrote this for my own local-first AI assistant, after I found a background loop shipping my personal profile to a hosted LLM provider every fifteen minutes. It had been doing that for weeks.

Nothing in the privacy design was broken. Personal-ness was classified from the *current user message*, which was correct as far as it went — but an always-appended "conversation so far" block was included in every outbound payload. A bare follow-up like `why?` after a personal turn therefore shipped the prior transcript to a hosted provider, even though the follow-up itself contained nothing personal. And the background loop never entered the request path at all, so the request-scoped gate simply never armed.

Two lessons are baked into this tool:

1. **Classify the payload at the wire, not the message at the door.** By the time the request is assembled, the history is inside `prompt` — so the same detectors see it.
2. **Runtime gating cannot see a loop that never calls it.** That one needs a static check, which is why an AST guard ships alongside the gateway.

---

## Threat model

What this tool defends against, and where each defense lives:

| Leak shape | Defense |
|---|---|
| Personal history/memory stapled onto a benign prompt | `classify()` runs over the full assembled payload at wire time, not the last message |
| Background loop / cron worker egressing outside any request path | `egress-guard-scan`, a static AST guard for CI |
| A detector that crashes, hangs, or returns garbage becoming a silent pass | Every layer is individually wrapped; faults degrade to `PERSONAL`, never to "allowed" |
| `10.evil.com` — a hostname that *looks* like a private IP | Endpoint locality parses as an IP literal first; a lookalike hostname is remote unless allow-listed |
| DNS rebinding during the locality check (resolve → private, connect → public) | No DNS resolution is performed, ever. Locality = literal host + explicit allowlist + `*.local` mDNS names |
| A "local fallback" URL that is not actually local re-leaking a refused payload | `contrib/local_fallback` drops any target that does not itself pass `is_local_endpoint()` |
| The published repo leaking the operator's own identity | Identity terms and machine names are env-supplied, never in source — and `test_publish_safety.py` pins it |

**Explicitly out of scope** — read the [Limitations](#limitations) before adopting:

- Anything that opens a raw socket, shells out to `curl`, or imports a provider SDK directly bypasses this completely. It is a discipline enforced at a chokepoint, not a firewall.
- Adversarial obfuscation that defeats your injected heuristics. The gateway limits a detector miss's blast radius; it cannot detect what your detectors cannot.
- Multi-tenant services. This was built for a single operator's machine.

---

## Architecture

```mermaid
flowchart TD
    P["assembled payload<br/>(prompt + history + memory)"] --> C{"classify()<br/>7-layer ladder"}
    C -- "PrivacyEnvelope asserts<br/>VERIFIED_PUBLIC" --> A["egress to hosted provider<br/>+ hash-only audit line"]
    C -- "PERSONAL / FINANCIAL /<br/>TRANSCRIPT / LOCAL_ONLY" --> D["refused: '' or<br/>local-model fallback"]
    C -- "UNKNOWN" --> POL{"enforce policy"}
    POL -- "block_personal (default)" --> A
    POL -- "strict" --> D
    C -. "any detector fault ⇒ PERSONAL" .-> D

    BG["background loop<br/>(never enters the request path)"] -. "invisible to runtime gating —<br/>caught statically instead" .-> S
    S{"egress-guard-scan<br/>static AST guard, run in CI"} -- "banned call outside<br/>with public_context()" --> F["exit 1"]
    S -- "clean" --> OK["exit 0"]

    classDef box fill:#1f2328,stroke:#768390,color:#e6edf3
    classDef deny fill:#1f2328,stroke:#DC143C,color:#e6edf3
    class P,C,A,POL,BG,S,OK box
    class D,F deny
```

*Enforce mode shown. Audit mode (the default) classifies and logs every payload but always passes it through — zero behavior change.*

---

## Install

```bash
pip install .          # or: pip install -e .
```

## Quickstart

```python
import egress_guard as eg

def my_provider_call(prompt, **kw):
    return "...hosted answer..."

# 1. Teach it what "personal" means in your domain. Detectors are INJECTED —
#    the gateway ships no built-in opinion and no identity terms of its own.
eg.register_classifiers(
    personal_fn=lambda t: "my therapist" in t.lower(),
    identity_terms=("ada-lovelace", "@ada"),
)

# 2. Route every hosted call through the gateway.
def ask(prompt):
    return eg.hosted_reply(prompt, provider="openai",
                           call_fn=my_provider_call, source="chat")

leaky = "history:\n[user] my therapist said to journal\nuser: why?"
print(eg.would_egress(leaky))   # (True, PERSONAL)  <- audit mode: classified, still allowed
print(repr(ask(leaky)))         # '...hosted answer...'
```

Now flip the switch — same code, no edits:

```bash
$ EGRESS_GUARD_MODE=enforce python quickstart.py
(False, <Classification.PERSONAL: 'personal'>)
''
```

The cue lives in the *history*, not the last line. That is the leak shape this tool exists to close.

A longer annotated version is in [`examples/quickstart.py`](examples/quickstart.py).

---

## How it works

### The classification ladder

`classify()` walks seven layers in a deliberate order, and **order is the design**:

| # | Layer | Result |
|---|-------|--------|
| 1 | `PrivacyEnvelope` asserting `VERIFIED_PUBLIC` | `VERIFIED_PUBLIC` — the only path to it |
| 2 | Armed personal-turn flag | `PERSONAL` |
| 3 | Byte-exact personal sentinel (no normalization) | `PERSONAL` |
| 4 | Financial detector | `FINANCIAL` |
| 5 | Personal-content detector over the **whole** payload | `PERSONAL` |
| 6 | Owner-identity terms, case-insensitive, anywhere | `PERSONAL` |
| 7 | Nothing matched | `UNKNOWN` |

### Fail-closed layering

Every detector layer is individually wrapped so a fault **can never fall through to "allowed"** — it degrades toward `PERSONAL`. A detector that raises, times out, or returns garbage produces a *denial* in enforce mode, not a pass. The boolean preflights (`egress_ok`, `egress_ok_public`) go further and wrap their entire body: any internal error refuses in enforce mode and allows in audit mode, so an audit rollout can never break your app and an enforce deployment can never leak on a fault.

### PrivacyEnvelope: public is asserted, never inferred

The gateway will not conclude "this is public" from the absence of PII hits. Absence of evidence is not evidence of absence — a detector that missed something looks *exactly* like clean data. So `VERIFIED_PUBLIC` can only be positively asserted by a caller constructing a `PrivacyEnvelope`, which records a `source` and a `reason`. The caller owns that assertion, and it is greppable in review.

```python
env = eg.PrivacyEnvelope(
    classification=eg.Classification.VERIFIED_PUBLIC,
    source="docs-lookup", reason="static public documentation",
)
eg.would_egress("what is the capital of France?", envelope=env)   # (True, VERIFIED_PUBLIC)
```

### Audit vs enforce

| | behavior |
|---|---|
| `audit` (default) | classify, log, **pass through**. Zero behavior change — safe to enable against a live app. |
| `enforce` | non-public payloads are refused (`''`, or reroute to a local model). |

Set via `EGRESS_GUARD_MODE`, so the flip is a config change plus a restart — instantly reversible, no code edit. Audit mode exists to produce the ground-truth log you tune thresholds on *before* you start denying traffic. (`MODE` is resolved at import time; setting the env var after import does nothing — set it before, or call `set_mode()`.)

Two enforce policies, via `EGRESS_GUARD_POLICY` (`EGRESS_GUARD_ENFORCE_POLICY` is accepted as an alias):

- **`block_personal`** (default) — deny the positively-personal classes (`PERSONAL`, `FINANCIAL`, `TRANSCRIPT`, `LOCAL_ONLY`). `UNKNOWN` still flows.
- **`strict`** — allow *only* `VERIFIED_PUBLIC`.

`block_personal` is the default for a migration reason worth stating plainly: in an existing codebase nothing asserts an envelope until call sites have been migrated, so `strict` would deny essentially all hosted egress on day one and silently turn the app local-only. `block_personal` still closes the original leak class, because `TRANSCRIPT` and `PERSONAL` are both denied and every fail-closed path degrades to `PERSONAL`.

The audit log is **hash-only** — SHA-256 and length, never payload content. It also carries a `would_block` shadow field, so while running in audit you can see exactly what enforce *would* have done. It is append-only with no rotation; rotate it externally if that matters to you.

### The AST guard

Runtime gating cannot catch a background loop that never calls it. So there is a static check:

```bash
egress-guard-scan src/ --banned my_hosted_call,my_other_hosted_call
```

It walks every `.py` file, finds background entrypoints (functions whose name looks like a loop/worker/cron/poller, or whose body contains `while True:` / `while 1:`), and flags calls to known hosted-egress functions inside them — unless the call is lexically inside a `with public_context():` block. That is the sole sanctioned escape hatch, and making it the only one is the point: it is greppable, reviewable, and narrow.

Exit `0` clean, `1` offenders. Unparseable files are reported explicitly rather than skipped silently — a security guard that reports a file it could not read as *clean* is a fail-open hole, which would contradict the entire thesis of the tool. `--strict` makes them fail the run.

The `--banned` defaults are placeholders: **the guard finds nothing until you supply your own hosted-call names.**

---

## What ships

| Module | Job |
|---|---|
| `gateway.py` | The choke point: `classify()`, the enforce policies, the hash-only audit log, `is_local_endpoint()`, and sticky session taint — a personal turn taints the session (8 turns / 30 min by default) so a later bare `why?` that drags the transcript along routes local |
| `context.py` | The `PERSONAL_TURN` context variable and `public_context()`, the one sanctioned escape hatch |
| `ast_guard.py` / `background_scan.py` | The static guard behind the `egress-guard-scan` console script |
| `no_bypass.py` | A second CI scanner: freezes *where* provider hostnames may appear in a codebase, so no new file can paste a provider URL and route around the gateway |
| `bootstrap.py` | `ensure_registered()` — minimal detectors for standalone worker processes that must not import the host app |
| `contrib/local_fallback.py` | Answer a refused turn from a local model — after verifying the fallback target is itself local |

---

## Design decisions

These are the three places where the obvious implementation is wrong.

### 1. `ipaddress.is_private` does not cover the Tailscale range

Tailscale assigns addresses from the CGNAT block `100.64.0.0/10`. Python disagrees that these are private:

```python
>>> ipaddress.ip_address("100.64.0.1").is_private
False
```

So the natural implementation — "is it private? then it's local" — classifies every node on your own tailnet as a **remote** endpoint. Depending on which way your policy leans, that either blocks all traffic to your own machines or, worse, treats a local model host as an untrusted third party and routes around it. `is_local_endpoint` checks `100.64.0.0/10` explicitly: a tailnet address is by definition a node in the operator's own device fleet.

### 2. The hostname prefix attack

The tempting way to detect a local endpoint is to check whether the hostname *starts with* `10.`, `192.168.`, or `172.16.`. This is a CVE-class bug. An attacker registers `10.evil.com`:

```python
>>> eg.is_local_endpoint("http://10.evil.com")
False        # correctly REMOTE — it is a hostname, not an IP literal
>>> eg.is_local_endpoint("http://100.100.100.100:11434")
True         # tailnet IP literal
```

A candidate host is parsed as an IP address **first**. Only if it is a genuine IP literal is it judged by range. Anything that merely *looks* like a private address but does not parse is a hostname, and unless it is allow-listed (or a `*.local` mDNS name) it is remote.

**No DNS resolution is performed, on purpose.** Resolving a name to decide "is this local" opens a DNS-rebinding / TOCTOU hole: the name resolves to a private address during the check, then to a public one at connect time. Locality is decided from the literal host, an explicit allowlist, and the `*.local` mDNS suffix — nothing is ever resolved. The consequence is worth knowing: a local model host that is not an IP literal (say `ollama.lan`) reads as remote until you add it to `EGRESS_GUARD_FLEET_HOSTS`. That is fail-closed and intended.

The shipped allowlist holds only universal entries (`localhost`, `host.docker.internal`, `host.wsl.internal`). Machine names are deployer-supplied via env — hard-coding someone's device names into a published allowlist is exactly the kind of leak this repo is about.

### 3. Why `UNKNOWN` fails closed

`UNKNOWN` means *no layer reached a conclusion* — which is precisely the state a novel leak arrives in. Treating "my detectors found nothing" as "safe to send" makes the system's guarantee only as strong as its weakest heuristic, and silently converts every detector gap into a data leak.

So `UNKNOWN` is never a positive safety signal. Under `strict` it is denied outright. Under the default `block_personal` it is permitted to flow — a deliberate, documented migration tradeoff, not an oversight — but **every fault path still degrades to `PERSONAL`, not to `UNKNOWN`**, so a broken detector is always a denial. `UNKNOWN` is the label for "nobody knows", and the only thing that ever earns a pass in `strict` is an envelope where a human took responsibility.

> **Footgun, stated loudly:** with no detectors registered, `classify()` returns `UNKNOWN` for everything, and the default policy lets it through — an unconfigured gateway looks like it is protecting you while permitting everything. `register_classifiers()` is not optional. The library emits a one-shot warning if an egress entry point is used before any detector is wired.

---

## Tests

**141 tests**, on stdlib + `pytest` alone — no network, no database, no host application.

```
tests/test_gateway.py             33
tests/test_enforce_hardening.py   36
tests/test_background_scan.py     30
tests/test_no_bypass.py           16
tests/test_publish_safety.py      16
tests/test_local_fallback.py      10
```

```bash
pip install -e ".[dev]" && pytest
```

`test_publish_safety.py` is the unusual one: it pins the properties that make this repo publishable — every env read uses one prefix, no absolute home paths, no hardcoded identity terms, the fleet allowlist contains only universal entries, and the package has zero third-party imports (proved against `sys.stdlib_module_names`).

---

## Limitations

Read this section before adopting it.

- **Single-author project with no external users.** It was written for, and is used on, one person's machine. It has not been reviewed, deployed, or stress-tested by anyone else. There are no benchmarks and no adoption to report.
- **It gates calls that go through it — it is not a network-level control.** Anything that opens a raw socket, shells out to `curl`, or imports a provider SDK directly bypasses it completely. It is a discipline enforced at a chokepoint, not a firewall. If you need a hard guarantee, you need egress filtering at the network layer; this complements that, it does not replace it.
- **The detectors are heuristics, and they are yours.** The gateway ships no built-in notion of "personal" — it is only as good as the `personal_fn` you inject. The layered fail-closed design limits the blast radius of a detector miss; it does not eliminate it.
- **The AST guard is a linter, not a proof.** It catches the specific shape of the incident that motivated it. It does not catch dynamic dispatch, aliased imports, threads started from non-loopish functions, loop conditions like `while not stop.is_set():`, or a nested `def` inside a `with public_context():` block. The full list is in the module docstring, and it is deliberately explicit.
- **Only exercised on CPython 3.13.** `requires-python` is pinned to `>=3.13` to match what has actually been run. The source is written to a 3.9-compatible language level, so lowering that floor is probably safe — but it needs a CI matrix before the claim is made, so it isn't made.

---

## License

MIT. See [LICENSE](LICENSE).

---

<div align="center">

Part of [Absent Born Labs](https://absentbornlabs.org) · more at [github.com/insomniac-asif](https://github.com/insomniac-asif)

</div>
