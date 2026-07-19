#!/usr/bin/env python3
"""egress_guard/no_bypass.py — CI guard: no hosted-provider hostname outside the gateway.

WHY: the gateway is only a real choke point if every hosted call in the codebase
actually routes through it. A new function pasting `https://api.example-llm.com/...`
directly would silently bypass classification and audit. This scanner freezes WHERE
provider hostnames are allowed to live.

POLICY (three tiers):
  1. ALLOWED   -- `allowed_files`: unconditional (the module that owns egress).
  2. ALLOWED   -- `scoped_allowances`: a file where hostnames may appear ONLY inside
     named function bodies (checked by AST line ranges) — the raw provider primitives
     whose shims call hosted_reply, plus helpers that classify + log before egress.
  3. WARN-ONLY -- `legacy_warn_files`: pre-existing occurrences that predate the
     gateway. Printed as warnings, not failures, until each is routed through the
     gateway. A hostname in a file in NO tier above FAILS.

A file is also accepted if it calls the gateway anywhere (`gated_re`): its hostnames are
then behind the choke point. `wired_files` is the regression guard for that — files
known to be routed through the gateway MUST keep a gateway call, or a refactor silently
reopens ungated egress.

Pure file scan (stdlib only) — imports nothing from the application under test, so it is
safe to run against a live process.
"""
from __future__ import annotations

import ast
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Set, Tuple

DEFAULT_GATED_RE = re.compile(
    r"\b(egress_ok|egress_ok_public|hosted_reply|note_egress|audit_only)\s*\(")

DEFAULT_SKIP_DIRS = frozenset({".git", "__pycache__", "node_modules", ".venv", "venv"})


@dataclass
class GuardConfig:
    """Every input is data, not a hardcoded path — the scanner is reusable across
    projects. See egress_guard.example.toml for a worked configuration."""
    root: str
    hostnames: Tuple[str, ...] = ()
    allowed_files: FrozenSet = frozenset()
    # file (repo-relative, forward slashes) -> function names whose bodies may hold a hostname
    scoped_allowances: Dict[str, Set[str]] = field(default_factory=dict)
    legacy_warn_files: FrozenSet = frozenset()
    wired_files: FrozenSet = frozenset()
    skip_dirs: FrozenSet = DEFAULT_SKIP_DIRS
    gated_re: object = DEFAULT_GATED_RE

    @property
    def host_re(self):
        return re.compile("|".join(re.escape(h) for h in self.hostnames)) if self.hostnames else None

    @classmethod
    def from_toml(cls, path: str, root: str | None = None) -> "GuardConfig":
        try:
            import tomllib  # Python 3.11+
        except ModuleNotFoundError as e:  # pragma: no cover - version dependent
            raise RuntimeError(
                "GuardConfig.from_toml needs Python 3.11+ (tomllib); construct "
                "GuardConfig(...) directly on older interpreters") from e
        with open(path, "rb") as f:
            data = tomllib.load(f)
        g = data.get("egress_guard", data)
        return cls(
            root=root or g.get("root") or os.getcwd(),
            hostnames=tuple(g.get("hostnames", ())),
            allowed_files=frozenset(g.get("allowed_files", ())),
            scoped_allowances={k: set(v) for k, v in (g.get("scoped_allowances", {}) or {}).items()},
            legacy_warn_files=frozenset(g.get("legacy_warn_files", ())),
            wired_files=frozenset(g.get("wired_files", ())),
            skip_dirs=frozenset(g.get("skip_dirs", DEFAULT_SKIP_DIRS)),
        )


def _rel(path: str, root: str) -> str:
    return os.path.relpath(path, root).replace(os.sep, "/")


def _iter_py_files(cfg: GuardConfig):
    for dirpath, dirnames, filenames in os.walk(cfg.root):
        # skip configured dirs AND any .bak snapshot directory (they hold full .py copies)
        dirnames[:] = [d for d in dirnames if d not in cfg.skip_dirs and ".bak" not in d]
        for fn in sorted(filenames):
            if not fn.endswith(".py") or ".bak" in fn:
                continue
            yield os.path.join(dirpath, fn)


def _host_hits(path: str, cfg: GuardConfig):
    host_re = cfg.host_re
    hits = []
    if host_re is None:
        return hits
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f, 1):
                m = host_re.search(line)
                if m:
                    hits.append((i, m.group(0), line.strip()[:120]))
    except OSError:
        pass
    return hits


def is_gated(path: str, cfg: GuardConfig | None = None) -> bool:
    """True if the file routes through the gateway anywhere."""
    rx = cfg.gated_re if cfg is not None else DEFAULT_GATED_RE
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return bool(rx.search(f.read()))
    except OSError:
        return False


def allowed_ranges(path: str, func_names) -> List[Tuple[int, int]]:
    """(start, end) line ranges of the named function bodies. Empty on parse error =>
    every hit in that file flags (the fail-CLOSED direction)."""
    try:
        with open(path, encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename=path)
    except (OSError, SyntaxError, UnicodeDecodeError):
        return []
    ranges = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in func_names:
            start = min([node.lineno] + [d.lineno for d in node.decorator_list])
            ranges.append((start, node.end_lineno or node.lineno))
    return ranges


def collect(cfg: GuardConfig):
    """Scan the tree. Returns (violations, warnings) as printable strings."""
    violations, warnings = [], []
    for path in _iter_py_files(cfg):
        rel = _rel(path, cfg.root)
        hits = _host_hits(path, cfg)
        if not hits:
            continue
        if rel in cfg.allowed_files:
            continue
        if rel in cfg.scoped_allowances:
            funcs = cfg.scoped_allowances[rel]
            ranges = allowed_ranges(path, funcs)
            for lineno, host, text in hits:
                if not any(a <= lineno <= b for a, b in ranges):
                    violations.append(
                        "%s:%d  %s outside allowed funcs %s\n      %s"
                        % (rel, lineno, host, sorted(funcs), text))
            continue
        if is_gated(path, cfg):
            # Routes through the gateway — hostnames are behind the choke point.
            continue
        if rel in cfg.legacy_warn_files:
            for lineno, host, text in hits:
                warnings.append("%s:%d  %s (legacy, warn-only)  %s" % (rel, lineno, host, text))
            continue
        for lineno, host, text in hits:
            violations.append("%s:%d  %s in non-allowlisted file\n      %s"
                              % (rel, lineno, host, text))
    return violations, warnings


def ungated_wired_files(cfg: GuardConfig) -> List[str]:
    """Files known to be routed through the gateway that no longer call it. A refactor
    that drops the gate silently reopens ungated egress."""
    missing = []
    for rel in sorted(cfg.wired_files):
        p = os.path.join(cfg.root, rel)
        if not os.path.exists(p):
            continue
        if not is_gated(p, cfg):
            missing.append(rel)
    return missing


def main(argv=None) -> int:  # pragma: no cover - thin CLI wrapper
    import argparse
    ap = argparse.ArgumentParser(prog="egress-guard-no-bypass")
    ap.add_argument("config", help="path to an egress_guard TOML config")
    ap.add_argument("--root", default=None)
    args = ap.parse_args(argv)
    cfg = GuardConfig.from_toml(args.config, root=args.root)
    violations, warnings = collect(cfg)
    for w in warnings:
        print("WARN egress-guard:", w)
    missing = ungated_wired_files(cfg)
    for m in missing:
        violations.append("%s  lost its gateway call (wired file)" % m)
    if not violations:
        print("egress-guard: OK (%d legacy warning(s))" % len(warnings))
        return 0
    print("egress-guard: %d VIOLATION(S):" % len(violations))
    for v in violations:
        print("  " + v)
    return 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
