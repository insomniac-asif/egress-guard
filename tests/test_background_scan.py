"""Tests for the AST guard against unguarded background egress.

Every input is a static fixture under tests/fixtures/background/ or an inline source
string. Nothing is imported and nothing makes a network call — the scanner only parses.

The fixtures deliberately use a hosted-call name (`hosted_reply_raw`) that is NOT in
DEFAULT_BANNED, so every assertion below has to configure the scanner. That is the point:
the shipped defaults are placeholders and each project supplies its own vocabulary.
"""
import os

from egress_guard import ast_guard
from egress_guard import background_scan as bs

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "background")
CFG = bs.GuardConfig(banned=frozenset({"hosted_reply_raw", "hosted_completion_raw"}))


def _fx(name):
    return os.path.join(FIXTURES, name)


def _scan(name, cfg=CFG):
    return bs.scan_file(_fx(name), cfg)


# --- the core rule -------------------------------------------------------- #
def test_clean_loop_has_no_offenders():
    result = _scan("clean_loop.py")
    assert result.offenders == ()
    assert result.ok is True


def test_unguarded_hosted_call_in_loop_is_flagged():
    offenders = _scan("offending_loop.py").offenders
    assert len(offenders) == 1
    assert offenders[0].function == "duty_loop"
    assert offenders[0].called == "hosted_reply_raw"
    assert offenders[0].lineno > 0


def test_public_context_wrapper_clears_it():
    assert _scan("wrapped_loop.py").offenders == ()


def test_opt_out_propagates_into_nested_with():
    assert _scan("nested_with.py").offenders == ()


def test_opt_out_does_not_leak_to_siblings_after_the_with():
    """The subtle one: the call INSIDE the with is clean, the call after it is not.
    A visitor holding the flag as instance state gets exactly this case wrong."""
    offenders = _scan("sibling_after_with.py").offenders
    assert len(offenders) == 1
    assert offenders[0].function == "rotation_worker"


def test_banned_call_in_context_expr_is_flagged():
    """`with public_context(hosted_reply_raw(...))` already put bytes on the wire before
    the opt-out applied, so the with-statement must not hide it."""
    offenders = _scan("context_expr_call.py").offenders
    assert len(offenders) == 1
    assert offenders[0].function == "harvest_cron"


def test_non_background_function_is_not_flagged():
    """Documented limit: only background-looking functions are inspected."""
    assert _scan("non_loop_caller.py").offenders == ()


def test_nested_loop_functions_report_one_offender_per_call():
    src = ("def outer_loop():\n"
           "    def inner_worker():\n"
           "        hosted_reply_raw('x')\n"
           "    inner_worker()\n")
    offenders = bs.scan_source(src, "nested.py", CFG)
    assert len(offenders) == 1               # deduped, not reported once per enclosing fn
    assert offenders[0].function == "outer_loop"   # attributed to the outermost loop


# --- fail-closed on unreadable input -------------------------------------- #
def test_unparseable_file_is_recorded_as_a_parse_failure():
    result = _scan("broken_syntax.py")
    assert result.offenders == ()
    assert len(result.parse_failures) == 1
    assert result.parse_failures[0].path.endswith("broken_syntax.py")
    assert "syntax error" in result.parse_failures[0].message


def test_parse_failure_is_visible_in_a_tree_scan():
    """A security guard that reports an unreadable file as CLEAN is fail-OPEN."""
    result = bs.scan_tree(FIXTURES, CFG)
    failed = sorted(os.path.basename(f.path) for f in result.parse_failures)
    assert failed == ["broken_syntax.py"]


def test_unreadable_path_is_a_parse_failure_not_a_crash(tmp_path):
    missing = str(tmp_path / "does_not_exist.py")
    result = bs.scan_file(missing, CFG)
    assert result.offenders == ()
    assert len(result.parse_failures) == 1


# --- whole-tree behavior -------------------------------------------------- #
def test_scan_tree_finds_every_offender_and_no_more():
    result = bs.scan_tree(FIXTURES, CFG)
    got = sorted((os.path.basename(o.path), o.function) for o in result.offenders)
    assert got == [
        ("context_expr_call.py", "harvest_cron"),
        ("offending_loop.py", "duty_loop"),
        ("sibling_after_with.py", "rotation_worker"),
    ]


def test_scan_tree_counts_files_scanned():
    result = bs.scan_tree(FIXTURES, CFG)
    assert result.files_scanned == len([f for f in os.listdir(FIXTURES) if f.endswith(".py")])


def test_scan_tree_accepts_a_single_file():
    result = bs.scan_tree(_fx("offending_loop.py"), CFG)
    assert len(result.offenders) == 1


# --- everything genericized is config-driven ------------------------------ #
def test_banned_set_is_config_driven():
    src = "def sync_loop():\n    while True:\n        my_own_provider_call('x')\n"
    assert bs.scan_source(src, "x.py", CFG) == []
    cfg = bs.GuardConfig(banned=frozenset({"my_own_provider_call"}))
    assert len(bs.scan_source(src, "x.py", cfg)) == 1


def test_loop_hints_are_config_driven():
    src = "def nightly_churn():\n    hosted_reply_raw('x')\n"
    assert bs.scan_source(src, "x.py", CFG) == []          # 'churn' is not a default hint
    cfg = bs.GuardConfig(banned=CFG.banned, loop_hints=bs.DEFAULT_LOOP_HINTS + ("churn",))
    assert len(bs.scan_source(src, "x.py", cfg)) == 1


def test_public_context_name_is_config_driven():
    src = ("def sync_loop():\n"
           "    with my_public_scope():\n"
           "        hosted_reply_raw('x')\n")
    assert len(bs.scan_source(src, "x.py", CFG)) == 1      # default name does not match
    cfg = bs.GuardConfig(banned=CFG.banned, public_context_name="my_public_scope")
    assert bs.scan_source(src, "x.py", cfg) == []


def test_config_from_env_replaces_banned_and_extends_hints_and_skips():
    env = {
        "EGRESS_GUARD_BANNED_CALLS": "call_a, call_b",
        "EGRESS_GUARD_LOOP_HINTS": "churn,tick",
        "EGRESS_GUARD_SKIP_DIRS": "vendor",
        "EGRESS_GUARD_PUBLIC_CONTEXT": "my_public_scope",
    }
    cfg = bs.GuardConfig.from_env(env)
    assert cfg.banned == frozenset({"call_a", "call_b"})          # REPLACES
    assert cfg.loop_hints == bs.DEFAULT_LOOP_HINTS + ("churn", "tick")   # EXTENDS
    assert "vendor" in cfg.skip_dirs and bs.DEFAULT_SKIP_DIRS <= cfg.skip_dirs
    assert cfg.public_context_name == "my_public_scope"


def test_config_defaults_when_env_unset():
    cfg = bs.GuardConfig.from_env({})
    assert cfg.banned == bs.DEFAULT_BANNED
    assert cfg.loop_hints == bs.DEFAULT_LOOP_HINTS
    assert cfg.skip_dirs == bs.DEFAULT_SKIP_DIRS
    assert cfg.public_context_name == "public_context"


def test_config_reads_the_real_environment(monkeypatch):
    monkeypatch.setenv("EGRESS_GUARD_BANNED_CALLS", "only_this_one")
    assert bs.GuardConfig.from_env().banned == frozenset({"only_this_one"})


def test_default_skip_dirs_do_not_hide_the_tests_tree():
    """Skipping tests/ by default would make an end-to-end fixture test pass vacuously."""
    assert "tests" not in bs.DEFAULT_SKIP_DIRS


def test_skip_dirs_are_honored(tmp_path):
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "loop.py").write_text(
        "def sync_loop():\n    hosted_reply_raw('x')\n", encoding="utf-8")
    assert len(bs.scan_tree(str(tmp_path), CFG).offenders) == 1
    cfg = bs.GuardConfig(banned=CFG.banned, skip_dirs=frozenset({"vendor"}))
    assert bs.scan_tree(str(tmp_path), cfg).offenders == ()


# --- the CLI -------------------------------------------------------------- #
def test_cli_exits_nonzero_on_offenders(capsys):
    rc = bs.main([FIXTURES, "--banned", "hosted_reply_raw"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "OFFENDER(S)" in err
    assert "duty_loop" in err


def test_cli_exits_zero_on_clean_tree(tmp_path, capsys):
    (tmp_path / "ok.py").write_text(
        "def sync_loop():\n    local_reply('x')\n", encoding="utf-8")
    rc = bs.main([str(tmp_path), "--banned", "hosted_reply_raw"])
    assert rc == 0
    assert "OK" in capsys.readouterr().out


def test_cli_strict_fails_on_unparseable_file(tmp_path, capsys):
    (tmp_path / "bad.py").write_text("def loop(:\n", encoding="utf-8")
    assert bs.main([str(tmp_path), "--banned", "hosted_reply_raw"]) == 0
    assert "COULD NOT BE PARSED" in capsys.readouterr().out
    assert bs.main([str(tmp_path), "--banned", "hosted_reply_raw", "--strict"]) == 1


def test_cli_quiet_says_nothing_when_clean(tmp_path, capsys):
    (tmp_path / "ok.py").write_text("def sync_loop():\n    local_reply('x')\n", encoding="utf-8")
    rc = bs.main([str(tmp_path), "--banned", "hosted_reply_raw", "--quiet"])
    captured = capsys.readouterr()
    assert rc == 0 and captured.out == "" and captured.err == ""


def test_cli_missing_path_exits_two(tmp_path, capsys):
    rc = bs.main([str(tmp_path / "nope"), "--banned", "hosted_reply_raw"])
    assert rc == 2
    assert "no such path" in capsys.readouterr().err


def test_cli_banned_flag_replaces_and_is_repeatable(tmp_path, capsys):
    (tmp_path / "a.py").write_text(
        "def sync_loop():\n    alpha_call('x')\n    beta_call('y')\n", encoding="utf-8")
    rc = bs.main([str(tmp_path), "--banned", "alpha_call", "--banned", "beta_call"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "alpha_call" in err and "beta_call" in err


def test_scan_root_env_is_used_when_no_paths_given(monkeypatch, tmp_path):
    monkeypatch.setenv("EGRESS_GUARD_SCAN_ROOT", str(tmp_path))
    args = ast_guard._build_parser().parse_args([])
    assert ast_guard._resolve_roots(args) == [str(tmp_path)]
    monkeypatch.delenv("EGRESS_GUARD_SCAN_ROOT", raising=False)
    monkeypatch.chdir(tmp_path)
    assert ast_guard._resolve_roots(args) == [os.getcwd()]


def test_background_scan_is_an_alias_of_ast_guard():
    """The CLI-facing module name and the implementation module must stay the same
    objects, or the console script and the docs drift apart."""
    assert bs.scan_tree is ast_guard.scan_tree
    assert bs.GuardConfig is ast_guard.GuardConfig
    assert bs.main is ast_guard.main
