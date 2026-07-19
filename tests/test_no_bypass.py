"""Tests for the no-bypass scanner: provider hostnames may only live behind the gateway.

Driven entirely against tests/fixtures/sample_project/ — a synthetic tree with one file
per policy tier. Nothing is imported from it and no network call is made; the scanner
only reads source.
"""
import os
import re

from egress_guard import no_bypass as nb

SAMPLE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "fixtures", "sample_project")

HOSTNAMES = ("api.groq.com", "api.mistral.ai", "api.search.brave.com")


def _cfg(**over):
    base = dict(
        root=SAMPLE,
        hostnames=HOSTNAMES,
        allowed_files=frozenset({"gateway/core.py"}),
        scoped_allowances={"app/providers.py": {"_provider_call_raw", "web_lookup"}},
        legacy_warn_files=frozenset({"app/legacy.py"}),
        wired_files=frozenset({"app/wired_ok.py", "app/wired_broken.py"}),
    )
    base.update(over)
    return nb.GuardConfig(**base)


def _violating_files(violations):
    return sorted({v.split(":", 1)[0] for v in violations})


# --- the three tiers ------------------------------------------------------ #
def test_expected_violations_and_nothing_else():
    violations, warnings = nb.collect(_cfg())
    assert _violating_files(violations) == ["app/bare.py", "app/providers.py"]
    assert len(violations) == 3      # 1 bare + 2 outside the allowed functions
    assert len(warnings) == 1


def test_allowlisted_file_is_never_flagged():
    violations, _ = nb.collect(_cfg())
    assert not any(v.startswith("gateway/core.py") for v in violations)


def test_hostname_inside_allowed_function_passes():
    """Both allowed functions hold a hostname and neither is reported: every violation
    line for that file falls OUTSIDE the AST line ranges of the allowed bodies."""
    path = os.path.join(SAMPLE, "app", "providers.py")
    ranges = nb.allowed_ranges(path, {"_provider_call_raw", "web_lookup"})
    assert len(ranges) == 2
    violations, _ = nb.collect(_cfg())
    lines = [int(re.match(r"app/providers\.py:(\d+)", v).group(1))
             for v in violations if v.startswith("app/providers.py")]
    assert lines
    assert not any(a <= ln <= b for ln in lines for a, b in ranges)


def test_hostname_outside_allowed_function_violates():
    violations, _ = nb.collect(_cfg())
    provider_hits = [v for v in violations if v.startswith("app/providers.py")]
    assert len(provider_hits) == 2
    assert all("outside allowed funcs" in v for v in provider_hits)


def test_gated_file_passes_without_being_allowlisted():
    violations, _ = nb.collect(_cfg())
    assert not any(v.startswith("app/gated.py") for v in violations)
    assert nb.is_gated(os.path.join(SAMPLE, "app", "gated.py")) is True


def test_bare_hostname_is_a_violation():
    violations, _ = nb.collect(_cfg())
    assert any(v.startswith("app/bare.py") and "non-allowlisted file" in v
               for v in violations)


def test_legacy_file_warns_but_does_not_fail():
    violations, warnings = nb.collect(_cfg())
    assert not any(v.startswith("app/legacy.py") for v in violations)
    assert len(warnings) == 1 and warnings[0].startswith("app/legacy.py")
    assert "warn-only" in warnings[0]


def test_removing_the_legacy_allowance_promotes_it_to_a_violation():
    violations, warnings = nb.collect(_cfg(legacy_warn_files=frozenset()))
    assert any(v.startswith("app/legacy.py") for v in violations)
    assert warnings == []


# --- wired-file regression guard ------------------------------------------ #
def test_wired_file_that_lost_its_gate_is_detected():
    assert nb.ungated_wired_files(_cfg()) == ["app/wired_broken.py"]


def test_wired_file_that_kept_its_gate_passes():
    cfg = _cfg(wired_files=frozenset({"app/wired_ok.py"}))
    assert nb.ungated_wired_files(cfg) == []


def test_missing_wired_file_is_skipped_not_failed():
    cfg = _cfg(wired_files=frozenset({"app/does_not_exist.py"}))
    assert nb.ungated_wired_files(cfg) == []


# --- fail-closed ---------------------------------------------------------- #
def test_unparseable_scoped_file_flags_every_hit(tmp_path):
    """If the AST cannot be built, the allowed line ranges are empty — so every hostname
    in that file flags. Fail-CLOSED: a broken file never silently earns an allowance."""
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "broken.py").write_text(
        'def _provider_call_raw(:\n    url = "https://api.groq.com/v1"\n', encoding="utf-8")
    cfg = nb.GuardConfig(root=str(tmp_path), hostnames=HOSTNAMES,
                         scoped_allowances={"app/broken.py": {"_provider_call_raw"}})
    violations, _ = nb.collect(cfg)
    assert len(violations) == 1
    assert "outside allowed funcs" in violations[0]
    assert nb.allowed_ranges(str(tmp_path / "app" / "broken.py"), {"_provider_call_raw"}) == []


def test_no_hostnames_configured_means_no_scan(tmp_path):
    (tmp_path / "x.py").write_text('U = "https://api.groq.com/v1"\n', encoding="utf-8")
    cfg = nb.GuardConfig(root=str(tmp_path), hostnames=())
    assert nb.collect(cfg) == ([], [])


# --- configuration -------------------------------------------------------- #
def test_config_is_data_not_hardcoded_paths():
    """The scanner must carry no knowledge of any particular project."""
    cfg = nb.GuardConfig(root=SAMPLE)
    assert cfg.hostnames == ()
    assert cfg.allowed_files == frozenset()
    assert cfg.scoped_allowances == {}
    assert cfg.wired_files == frozenset()


def test_skip_dirs_are_honored(tmp_path):
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "x.py").write_text('U = "https://api.groq.com/v1"\n', encoding="utf-8")
    assert len(nb.collect(nb.GuardConfig(root=str(tmp_path), hostnames=HOSTNAMES))[0]) == 1
    cfg = nb.GuardConfig(root=str(tmp_path), hostnames=HOSTNAMES,
                         skip_dirs=frozenset({"vendor"}))
    assert nb.collect(cfg)[0] == []


def test_from_toml_round_trips(tmp_path):
    import sys
    if sys.version_info < (3, 11):
        return  # tomllib is 3.11+; GuardConfig(...) is the documented path below that
    (tmp_path / "guard.toml").write_text(
        '[egress_guard]\n'
        'hostnames = ["api.groq.com"]\n'
        'allowed_files = ["gateway/core.py"]\n'
        'legacy_warn_files = ["app/legacy.py"]\n'
        'wired_files = ["app/wired_ok.py"]\n'
        '[egress_guard.scoped_allowances]\n'
        '"app/providers.py" = ["_provider_call_raw", "web_lookup"]\n',
        encoding="utf-8")
    cfg = nb.GuardConfig.from_toml(str(tmp_path / "guard.toml"), root=SAMPLE)
    assert cfg.hostnames == ("api.groq.com",)
    assert cfg.allowed_files == frozenset({"gateway/core.py"})
    assert cfg.scoped_allowances == {"app/providers.py": {"_provider_call_raw", "web_lookup"}}
    violations, warnings = nb.collect(cfg)
    assert _violating_files(violations) == ["app/bare.py", "app/providers.py"]
