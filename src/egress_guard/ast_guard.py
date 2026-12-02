#!/usr/bin/env python3
"""Static (AST) guard against the unguarded-background-egress class of leak.

WHY
---
A background loop or cron job that reaches a HOSTED (cloud) provider runs *outside*
any request. A request-scoped privacy gate therefore never arms, and personal content
can egress completely unchecked.

This exists because of a real incident on the author's own machine: a background duty
loop shipped the operator's personal profile to a hosted LLM provider every fifteen
minutes, for weeks. Nothing in the request-scoped privacy design was broken -- the loop
simply never entered the request path where every privacy check lived. Runtime gating
alone could not have caught it, because at runtime the loop looked like a perfectly
ordinary caller. It took reading the code to see it.

So: read the code.

WHAT
----
Walk every ``.py`` file under the scan root, find background entrypoints (functions
whose name looks like a loop / worker / cron / poller, or whose body contains an
unconditional ``while True:``), and FLAG any call to a known hosted-egress function
inside one -- UNLESS that call is lexically inside a ``with public_context():`` block.

``public_context()`` is the sole sanctioned escape hatch, reserved for data that has
been verified to carry nothing personal. Making it the *only* way to silence this
check is the point: the escape hatch is greppable, reviewable, and narrow.

USAGE
-----
    egress-guard-scan [PATH ...] --banned my_hosted_call,my_other_hosted_call

Exit 0 = clean, exit 1 = offenders printed (or, under ``--strict``, unparseable files).
Run it in CI, and before any deploy that touches background workers.

The defaults for ``--banned`` are placeholders. Every project must supply its own
hosted-call function names; the guard finds nothing until you do.

LIMITATIONS
-----------
This is a heuristic linter, not a proof. It catches the specific shape of the incident
that motivated it -- a named background function calling a known hosted-provider
function without an explicit public-context wrapper. It does NOT catch:

* dynamic dispatch: ``getattr(mod, name)()``, dict-of-callables, or a call routed
  through a generic wrapper layer whose own name is not in the banned set;
* aliased imports: ``from providers import hosted_reply as h`` then ``h(...)`` --
  matching is by called-name only, so add the alias to the banned set;
* egress from a thread or task started inside a function that does not itself look
  loopish;
* loop conditions other than ``while True:`` / ``while 1:`` -- e.g.
  ``while not stop_event.is_set():`` or ``async for _ in ticker():``. Those are
  covered only if the enclosing function's *name* matches a loop hint;
* a nested ``def`` written inside a ``with public_context():`` block. Its body is
  treated as public even though it actually executes later, outside the block.
  ``public_context`` is dynamically scoped at runtime, so a purely lexical scan
  cannot resolve this either way; wrap the individual call instead of the ``def``.

Unparseable files are reported explicitly rather than skipped silently -- a security
guard that reports a file it could not read as CLEAN is a fail-open hole, which would
contradict the entire thesis of this tool. Use ``--strict`` to make them fail the run.

Stdlib only. No third-party dependencies.
"""

from __future__ import annotations

import argparse
import ast
import os
import sys
from dataclasses import dataclass
from typing import Iterable, Sequence

__all__ = [
    "DEFAULT_BANNED",
    "DEFAULT_LOOP_HINTS",
    "DEFAULT_SKIP_DIRS",
    "DEFAULT_PUBLIC_CONTEXT",
    "GuardConfig",
    "Offender",
    "ParseFailure",
    "ScanResult",
    "scan_source",
    "scan_file",
    "scan_tree",
    "format_report",
    "main",
]

# --------------------------------------------------------------------------- defaults

# Deliberately generic placeholders. A project fills in the real names of its
# hosted-provider primitives (the functions that actually put bytes on the wire).
DEFAULT_BANNED = frozenset({"hosted_reply", "hosted_completion"})

# Name fragments that mark a function as a background entrypoint. These are additive:
# they are a universally-reasonable baseline that a project extends with its own
# naming conventions, never a set you need to replace wholesale.
DEFAULT_LOOP_HINTS = (
    "_loop", "_cron", "_worker", "_task", "_poll", "_watch", "_daemon",
    "scheduler", "rotation",
)

# Directories that never contain first-party source. NOTE: "tests" is deliberately
# NOT here. Skipping tests would blind the guard to its own fixtures, and test helpers
# are perfectly capable of calling a hosted provider from a loop.
DEFAULT_SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "__pycache__", "node_modules",
    ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache",
    "build", "dist", ".eggs",
})

DEFAULT_PUBLIC_CONTEXT = "public_context"

_ENV_BANNED = "EGRESS_GUARD_BANNED_CALLS"
_ENV_LOOP_HINTS = "EGRESS_GUARD_LOOP_HINTS"
_ENV_SKIP_DIRS = "EGRESS_GUARD_SKIP_DIRS"
_ENV_PUBLIC_CONTEXT = "EGRESS_GUARD_PUBLIC_CONTEXT"
_ENV_SCAN_ROOT = "EGRESS_GUARD_SCAN_ROOT"


def _split(raw: str) -> list[str]:
    """Split a comma-separated env/CLI value, dropping blanks and surrounding space."""
    return [part.strip() for part in (raw or "").split(",") if part.strip()]


def _split_all(values: Iterable[str] | None) -> list[str]:
    """Flatten repeatable CLI options that may each also be comma-separated."""
    out: list[str] = []
    for value in values or ():
        out.extend(_split(value))
    return out


# ----------------------------------------------------------------------------- config


@dataclass(frozen=True)
class GuardConfig:
    """Everything project-specific about a scan.

    Resolution order is CLI > environment > default. ``banned`` and
    ``public_context_name`` REPLACE the default (they are project vocabulary, and the
    shipped defaults are placeholders). ``loop_hints`` and ``skip_dirs`` EXTEND the
    default, because the baselines there are useful in every project.
    """

    banned: frozenset[str] = DEFAULT_BANNED
    loop_hints: tuple[str, ...] = DEFAULT_LOOP_HINTS
    skip_dirs: frozenset[str] = DEFAULT_SKIP_DIRS
    public_context_name: str = DEFAULT_PUBLIC_CONTEXT

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "GuardConfig":
        env = os.environ if env is None else env
        banned = _split(env.get(_ENV_BANNED, ""))
        hints = _split(env.get(_ENV_LOOP_HINTS, ""))
        skips = _split(env.get(_ENV_SKIP_DIRS, ""))
        return cls(
            banned=frozenset(banned) if banned else DEFAULT_BANNED,
            loop_hints=DEFAULT_LOOP_HINTS + tuple(hints),
            skip_dirs=DEFAULT_SKIP_DIRS | frozenset(skips),
            public_context_name=(
                env.get(_ENV_PUBLIC_CONTEXT, "").strip() or DEFAULT_PUBLIC_CONTEXT
            ),
        )


# ---------------------------------------------------------------------------- results


@dataclass(frozen=True)
class Offender:
    """One un-gated hosted call reachable from one background entrypoint."""

    path: str
    lineno: int
    function: str
    called: str


@dataclass(frozen=True)
class ParseFailure:
    """A file the scanner could not read or parse. Never counted as clean."""

    path: str
    message: str


@dataclass(frozen=True)
class ScanResult:
    offenders: tuple[Offender, ...] = ()
    parse_failures: tuple[ParseFailure, ...] = ()
    files_scanned: int = 0

    def merge(self, other: "ScanResult") -> "ScanResult":
        return ScanResult(
            offenders=self.offenders + other.offenders,
            parse_failures=self.parse_failures + other.parse_failures,
            files_scanned=self.files_scanned + other.files_scanned,
        )

    @property
    def ok(self) -> bool:
        """Clean ignoring parse failures. ``--strict`` additionally requires none."""
        return not self.offenders


# ------------------------------------------------------------------------- AST walking


def _is_loopish(fn: ast.AST, hints: Sequence[str]) -> bool:
    """True if `fn` looks like a background entrypoint.

    Two independent signals, either sufficient: the function's NAME matches a loop
    hint, or its body contains an unconditional `while True:` / `while 1:`.
    """
    name = (getattr(fn, "name", "") or "").lower()
    if any(hint in name for hint in hints):
        return True
    for node in ast.walk(fn):
        if isinstance(node, ast.While) and isinstance(node.test, ast.Constant):
            value = node.test.value
            # `while True:` and `while 1:` are the same loop. Compare by value, but
            # exclude non-numeric truthy constants so `while "x":` is not treated as
            # a deliberate infinite loop idiom.
            if value is True or (isinstance(value, int) and value == 1):
                return True
    return False


def _called_name(call: ast.Call) -> str:
    """The bare name of a call target: `f()` -> "f", `mod.f()` -> "f", else ""."""
    func = call.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _walk_fn(fn: ast.AST, path: str, config: GuardConfig) -> list[Offender]:
    """Report banned calls inside `fn` that are NOT lexically within a
    `with public_context():` block.

    The public-context flag is threaded explicitly through the recursion rather than
    held as visitor state, so it applies to exactly the `with` body and nothing after
    it. A boolean attribute on an ast.NodeVisitor would leak the elevated flag to
    every sibling statement following the block.
    """
    out: list[Offender] = []
    fn_name = getattr(fn, "name", "<lambda>")

    def visit(node: ast.AST, in_public: bool) -> None:
        if isinstance(node, (ast.With, ast.AsyncWith)):
            opens_public = any(
                isinstance(item.context_expr, ast.Call)
                and _called_name(item.context_expr) == config.public_context_name
                for item in node.items
            )
            # The context expressions are evaluated BEFORE the block is entered, so a
            # banned call used to build the context manager -- `with
            # public_context(hosted_reply()):` -- is NOT protected by it. Visit them
            # at the outer privilege level, never the elevated one.
            for item in node.items:
                visit(item.context_expr, in_public)
                if item.optional_vars is not None:
                    visit(item.optional_vars, in_public)
            child_public = in_public or opens_public
            for stmt in node.body:
                visit(stmt, child_public)
            return

        if isinstance(node, ast.Call):
            name = _called_name(node)
            if name in config.banned and not in_public:
                out.append(Offender(path, getattr(node, "lineno", 0), fn_name, name))
            # Fall through: arguments may themselves contain banned calls.

        for child in ast.iter_child_nodes(node):
            visit(child, in_public)

    for stmt in getattr(fn, "body", []) or []:
        visit(stmt, False)
    return out


def scan_source(source: str, path: str, config: GuardConfig | None = None) -> list[Offender]:
    """Scan Python source text. Raises SyntaxError if `source` does not parse.

    Exposed separately from `scan_file` so tests can drive the analysis from a string
    with no filesystem involved.
    """
    config = config or GuardConfig()
    tree = ast.parse(source, filename=path)
    offenders: list[Offender] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _is_loopish(
            node, config.loop_hints
        ):
            offenders += _walk_fn(node, path, config)
    return _dedupe(offenders)


def _dedupe(offenders: Iterable[Offender]) -> list[Offender]:
    """One report per (file, line, callee).

    A nested loopish function is visited twice: once while descending through its
    enclosing loop, and once in its own right. Both reports describe the same wire
    call, so keep the first -- `ast.walk` is breadth-first, so that is the outermost
    enclosing loop, which is the more useful attribution.
    """
    seen: set[tuple[str, int, str]] = set()
    out: list[Offender] = []
    for offender in offenders:
        key = (offender.path, offender.lineno, offender.called)
        if key not in seen:
            seen.add(key)
            out.append(offender)
    return out


def scan_file(path: str, config: GuardConfig | None = None) -> ScanResult:
    """Scan one file. A file that cannot be read or parsed is recorded as a
    ParseFailure, NEVER silently reported clean."""
    config = config or GuardConfig()
    try:
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
    except OSError as exc:
        return ScanResult(parse_failures=(ParseFailure(path, "unreadable: %s" % exc),))
    except UnicodeDecodeError as exc:
        return ScanResult(parse_failures=(ParseFailure(path, "not utf-8: %s" % exc),))

    try:
        offenders = scan_source(source, path, config)
    except SyntaxError as exc:
        return ScanResult(
            parse_failures=(ParseFailure(path, "syntax error at line %s: %s"
                                         % (exc.lineno, exc.msg)),),
            files_scanned=1,
        )
    except (ValueError, RecursionError) as exc:
        # ast.parse raises ValueError on e.g. embedded null bytes; deeply nested
        # literals can exhaust the recursion limit.
        return ScanResult(
            parse_failures=(ParseFailure(path, "unparseable: %s" % exc),),
            files_scanned=1,
        )
    return ScanResult(offenders=tuple(offenders), files_scanned=1)


def scan_tree(root: str, config: GuardConfig | None = None) -> ScanResult:
    """Recursively scan every .py file under `root`. `root` may also be a single file."""
    config = config or GuardConfig()
    result = ScanResult()
    walk_failures: list[ParseFailure] = []

    if not os.path.exists(root):
        return ScanResult(parse_failures=(ParseFailure(root, "no such path"),))

    if os.path.isfile(root):
        return scan_file(root, config)

    def record_walk_failure(exc: OSError) -> None:
        path = exc.filename if isinstance(exc.filename, str) else root
        reason = exc.strerror if isinstance(exc.strerror, str) else "unknown error"
        walk_failures.append(
            ParseFailure(path, "unreadable directory: %s" % reason)
        )

    for dirpath, dirnames, filenames in os.walk(root, onerror=record_walk_failure):
        # In-place mutation is what prunes the walk; a new list would not.
        dirnames[:] = [d for d in dirnames if d not in config.skip_dirs]
        for filename in sorted(filenames):
            if filename.endswith(".py"):
                result = result.merge(scan_file(os.path.join(dirpath, filename), config))
    return result.merge(ScanResult(parse_failures=tuple(walk_failures)))


# ----------------------------------------------------------------------------- report


def format_report(result: ScanResult, roots: Sequence[str], public_context_name: str
                  = DEFAULT_PUBLIC_CONTEXT) -> str:
    """Render a scan result as the text the CLI prints."""
    # Paths are printed relative to the single scan root, so a CI log reads cleanly.
    # When that root is itself a file, relativize against its directory — otherwise
    # every path collapses to ".".
    if len(roots) == 1:
        base = os.path.dirname(roots[0]) if os.path.isfile(roots[0]) else roots[0]
    else:
        base = os.getcwd()
    lines: list[str] = []

    if result.parse_failures:
        lines.append(
            "background-egress guard: %d FILE(S) COULD NOT BE PARSED — these were "
            "NOT checked:" % len(result.parse_failures)
        )
        for failure in result.parse_failures:
            lines.append("  %s  (%s)" % (_rel(failure.path, base), failure.message))
        lines.append("")

    if not result.offenders:
        lines.append(
            "background-egress guard: OK — no un-gated hosted calls in any background "
            "loop (%d file(s) scanned)" % result.files_scanned
        )
        return "\n".join(lines)

    lines.append(
        "background-egress guard: %d OFFENDER(S) — a hosted-egress function is "
        "reachable from a background loop without %s():"
        % (len(result.offenders), public_context_name)
    )
    for offender in result.offenders:
        lines.append(
            "  %s:%d  loop %s()  calls  %s(...)"
            % (_rel(offender.path, base), offender.lineno, offender.function,
               offender.called)
        )
    lines.append("")
    lines.append(
        "Fix: route personal data through a local, fail-closed provider, OR — only for "
        "data verified to carry nothing personal — wrap the single call in "
        "`with %s():`." % public_context_name
    )
    return "\n".join(lines)


def _rel(path: str, base: str) -> str:
    try:
        return os.path.relpath(path, base)
    except ValueError:  # different drives on Windows
        return path


# -------------------------------------------------------------------------- entrypoint


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="egress-guard-scan",
        description=(
            "Flag calls to hosted-egress functions made from background loops without "
            "an explicit `with public_context():` wrapper."
        ),
        epilog=(
            "The default --banned names are placeholders: supply your own project's "
            "hosted-call function names or the guard will find nothing."
        ),
    )
    parser.add_argument(
        "paths", nargs="*", metavar="PATH",
        help="files or directories to scan (default: $%s, else the current directory)"
             % _ENV_SCAN_ROOT,
    )
    parser.add_argument(
        "--banned", action="append", metavar="NAME[,NAME...]",
        help="function names that put bytes on the wire to a hosted provider. "
             "REPLACES the defaults. Repeatable; each value may be comma-separated. "
             "Env: %s" % _ENV_BANNED,
    )
    parser.add_argument(
        "--loop-hint", action="append", metavar="FRAGMENT[,...]",
        help="extra name fragments that mark a function as a background entrypoint. "
             "ADDS to the defaults. Env: %s" % _ENV_LOOP_HINTS,
    )
    parser.add_argument(
        "--skip-dir", action="append", metavar="DIR[,...]",
        help="extra directory names to prune from the walk. ADDS to the defaults. "
             "Env: %s" % _ENV_SKIP_DIRS,
    )
    parser.add_argument(
        "--public-context", metavar="NAME", default=None,
        help="name of the sanctioned escape-hatch context manager "
             "(default: %s). Env: %s" % (DEFAULT_PUBLIC_CONTEXT, _ENV_PUBLIC_CONTEXT),
    )
    parser.add_argument(
        "--strict", action="store_true",
        help="also exit non-zero if any file could not be parsed (a file the guard "
             "could not read is a file it could not clear)",
    )
    parser.add_argument(
        "--quiet", action="store_true",
        help="print nothing when the scan is clean",
    )
    return parser


def _config_from_args(args: argparse.Namespace) -> GuardConfig:
    config = GuardConfig.from_env()
    banned = _split_all(args.banned)
    hints = _split_all(args.loop_hint)
    skips = _split_all(args.skip_dir)
    return GuardConfig(
        banned=frozenset(banned) if banned else config.banned,
        loop_hints=config.loop_hints + tuple(hints),
        skip_dirs=config.skip_dirs | frozenset(skips),
        public_context_name=(args.public_context or "").strip()
        or config.public_context_name,
    )


def _resolve_roots(args: argparse.Namespace) -> list[str]:
    if args.paths:
        return list(args.paths)
    from_env = _split(os.environ.get(_ENV_SCAN_ROOT, ""))
    return from_env or [os.getcwd()]


def main(argv: Sequence[str] | None = None) -> int:
    """Console-script entrypoint. Returns a process exit code; prints the report."""
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    config = _config_from_args(args)
    roots = _resolve_roots(args)

    missing = [root for root in roots if not os.path.exists(root)]
    if missing:
        print("background-egress guard: no such path: %s" % ", ".join(missing),
              file=sys.stderr)
        return 2

    result = ScanResult()
    for root in roots:
        result = result.merge(scan_tree(root, config))

    failed = bool(result.offenders) or (args.strict and bool(result.parse_failures))
    if args.quiet and not failed and not result.parse_failures:
        return 0

    report = format_report(result, roots, config.public_context_name)
    print(report, file=sys.stderr if failed else sys.stdout)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
