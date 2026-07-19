"""Tests for the properties that make this repo publishable and portable.

The point of this tool is that it can be published. These tests assert the things that
would quietly stop being true during a refactor: no host-specific configuration baked
into source, one consistent env-var namespace, no third-party imports, and an audit log
that never lands inside the package directory.
"""
import ast
import os
import re
import sys

import egress_guard
from egress_guard import ast_guard
from egress_guard import bootstrap as boot
from egress_guard import gateway as eg

PKG_DIR = os.path.dirname(os.path.abspath(egress_guard.__file__))     # src/egress_guard
REPO_ROOT = os.path.dirname(os.path.dirname(PKG_DIR))
TESTS_DIR = os.path.dirname(os.path.abspath(__file__))

# The only env vars read that are not ours: the freedesktop state-dir convention.
FOREIGN_ENV_ALLOWED = {"XDG_STATE_HOME", "HOME"}

_ENV_RE = re.compile(r"""environ(?:\.get)?\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']"""
                     r"""|environ\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\]""")


def _py_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {"__pycache__", ".git"}]
        for fn in sorted(filenames):
            if fn.endswith(".py"):
                yield os.path.join(dirpath, fn)


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


# --- one env-var namespace ------------------------------------------------ #
def test_every_literal_env_read_uses_the_egress_guard_prefix():
    offenders = []
    for path in _py_files(PKG_DIR):
        for m in _ENV_RE.finditer(_read(path)):
            name = m.group(1) or m.group(2)
            if name in FOREIGN_ENV_ALLOWED or name.startswith("EGRESS_GUARD_"):
                continue
            offenders.append(f"{os.path.relpath(path, REPO_ROOT)}: {name}")
    assert offenders == [], offenders


def test_no_foreign_env_prefix_survives_anywhere_in_the_repo():
    """A leftover host-application prefix would mean the rename was incomplete and the
    documented variable simply would not work."""
    pattern = re.compile(
        r"\b[A-Z][A-Z0-9]*_(?:EGRESS|FLEET_HOSTS|ENFORCE_POLICY|LOCAL_FALLBACK)[A-Z0-9_]*")
    offenders = []
    for root in (PKG_DIR, TESTS_DIR):
        for path in _py_files(root):
            for token in pattern.findall(_read(path)):
                if not token.startswith("EGRESS_GUARD_"):
                    offenders.append(f"{os.path.relpath(path, REPO_ROOT)}: {token}")
    assert offenders == [], offenders


def test_documented_env_vars_are_the_ones_actually_read():
    """Catches both direct `os.environ.get("EGRESS_GUARD_X")` reads and the module
    constants that hold a variable name."""
    name_re = re.compile(r"EGRESS_GUARD_[A-Z0-9_]+")
    read_names = set()
    for path in _py_files(PKG_DIR):
        read_names.update(name_re.findall(_read(path)))
    assert read_names == {
        "EGRESS_GUARD_MODE",
        "EGRESS_GUARD_POLICY",
        "EGRESS_GUARD_ENFORCE_POLICY",   # documented alias of EGRESS_GUARD_POLICY
        "EGRESS_GUARD_AUDIT_PATH",
        "EGRESS_GUARD_FLEET_HOSTS",
        "EGRESS_GUARD_IDENTITY_TERMS",
        "EGRESS_GUARD_BANNED_CALLS",
        "EGRESS_GUARD_LOOP_HINTS",
        "EGRESS_GUARD_SKIP_DIRS",
        "EGRESS_GUARD_PUBLIC_CONTEXT",
        "EGRESS_GUARD_SCAN_ROOT",
        "EGRESS_GUARD_LOCAL_FALLBACK_URL",
        "EGRESS_GUARD_LOCAL_FALLBACK_MODEL",
    }


# --- nothing host-specific is baked into source --------------------------- #
def test_no_absolute_home_paths_in_source():
    offenders = []
    for root in (PKG_DIR, TESTS_DIR):
        for path in _py_files(root):
            if re.search(r"/home/[a-z]", _read(path)):
                offenders.append(os.path.relpath(path, REPO_ROOT))
    assert offenders == [], offenders


def test_identity_terms_are_never_hardcoded():
    """Identity terms are the operator's own names/handles. A literal tuple of strings
    passed to register_classifiers would publish them."""
    src = _read(os.path.join(PKG_DIR, "bootstrap.py"))
    assert "identity_terms=identity_terms()" in src
    assert re.search(r"""identity_terms\s*=\s*\(\s*["']""", src) is None
    assert boot.identity_terms() == ()          # nothing configured => nothing asserted


def test_fleet_allowlist_ships_only_universal_entries():
    """Real fleet node names belong in EGRESS_GUARD_FLEET_HOSTS, never in source."""
    assert eg._FLEET_HOSTNAMES == frozenset(
        {"localhost", "host.docker.internal", "host.wsl.internal"})


def test_banned_call_defaults_are_generic_placeholders():
    """The scanner must not ship one project's private provider-function names."""
    assert ast_guard.DEFAULT_BANNED == frozenset({"hosted_reply", "hosted_completion"})
    for name in ast_guard.DEFAULT_BANNED:
        assert not name.startswith("_"), name       # no private symbols from a host app


def test_loop_hints_are_generic_python_conventions():
    """Hints must be naming conventions, not one project's loop codenames."""
    for hint in ast_guard.DEFAULT_LOOP_HINTS:
        assert hint.startswith("_") or hint in ("scheduler", "rotation"), hint


def test_only_one_copy_of_the_package_exists():
    """src-layout: a stray top-level egress_guard/ would shadow the real package
    depending on sys.path order — two divergent copies of a security module."""
    assert os.path.isdir(os.path.join(REPO_ROOT, "src", "egress_guard"))
    assert not os.path.isdir(os.path.join(REPO_ROOT, "egress_guard"))


# --- the audit log never lands inside the package ------------------------- #
def test_default_audit_path_is_outside_the_package(monkeypatch):
    monkeypatch.delenv("EGRESS_GUARD_AUDIT_PATH", raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", "/tmp/xdg-state-test")
    path = eg._default_audit_path()
    assert path == os.path.join("/tmp/xdg-state-test", "egress-guard", "egress_audit.jsonl")
    assert not path.startswith(PKG_DIR)


def test_audit_path_is_env_overridable(monkeypatch, tmp_path):
    target = str(tmp_path / "custom" / "audit.jsonl")
    monkeypatch.setenv("EGRESS_GUARD_AUDIT_PATH", target)
    assert eg._default_audit_path() == target


def test_audit_write_creates_missing_parent_directory(tmp_path):
    eg.set_audit_path(str(tmp_path / "nested" / "deeper" / "audit.jsonl"))
    eg.note_egress("payload", provider="p")
    assert os.path.exists(eg.get_audit_path())


def test_audit_write_never_raises_on_an_unwritable_path():
    """Logging is best-effort: a broken log path must never break egress decisions."""
    eg.set_audit_path("/proc/definitely-not-writable/audit.jsonl")
    allowed, cls = eg.note_egress("payload", provider="p")
    assert allowed is True and cls == eg.Classification.UNKNOWN


# --- stdlib only ---------------------------------------------------------- #
def _top_level_imports(path):
    tree = ast.parse(_read(path), filename=path)
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                roots.add(a.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                roots.add(node.module.split(".")[0])
    return roots


def test_package_has_zero_third_party_imports():
    """'stdlib only, no dependencies' is a claim this suite must actually prove."""
    stdlib = getattr(sys, "stdlib_module_names", None)
    if stdlib is None:            # pragma: no cover - Python < 3.10
        return
    offenders = []
    for path in _py_files(PKG_DIR):
        for root in _top_level_imports(path):
            if root in stdlib or root == "egress_guard":
                continue
            offenders.append(f"{os.path.relpath(path, REPO_ROOT)}: {root}")
    assert offenders == [], offenders


def test_gateway_imports_nothing_but_stdlib_not_even_its_own_package():
    """The choke point must stay import-light and circular-safe — that is what lets a
    worker process load it without dragging in the host application."""
    roots = _top_level_imports(os.path.join(PKG_DIR, "gateway.py"))
    assert "egress_guard" not in roots
    src = _read(os.path.join(PKG_DIR, "gateway.py"))
    assert re.search(r"^\s*from\s+\.", src, re.M) is None


def test_package_init_only_re_exports_the_gateway():
    """A config load or a heavy import in __init__ would reintroduce the coupling the
    by-path import test in test_gateway.py exists to rule out."""
    tree = ast.parse(_read(os.path.join(PKG_DIR, "__init__.py")))
    imports = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    assert imports, "__init__ should re-export the public API"
    for node in imports:
        assert isinstance(node, ast.ImportFrom)
        assert node.module == "gateway" and node.level == 1
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom, ast.Expr, ast.Assign)):
            continue
        raise AssertionError(f"unexpected statement in __init__: {type(node).__name__}")
