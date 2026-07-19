"""Tests for the local-fallback resolver.

The property under test is the sharpest idea in the subsystem: a "local fallback" target
must ITSELF satisfy is_local_endpoint(), or the fallback forwards the exact payload the
gateway just refused. Everything else in the host application's streaming layer is out of
scope here — see the README for what was deliberately not ported.
"""
from egress_guard import gateway as eg
from egress_guard.contrib import local_fallback as lf

LOCAL = "http://127.0.0.1:9999/v1/chat/completions"
CLOUD = "https://api.openai.com/v1/chat/completions"


def test_resolver_refuses_non_local_env_override(monkeypatch):
    """A cloud URL in the env override would forward the denied payload."""
    monkeypatch.setenv(lf.ENV_URL, CLOUD)
    monkeypatch.setenv(lf.ENV_MODEL, "some-model")
    got = lf.resolve_local_fallback_target()
    assert got is None or eg.is_local_endpoint(got[0]), got


def test_env_override_wins_when_local(monkeypatch):
    monkeypatch.setenv(lf.ENV_URL, LOCAL)
    monkeypatch.setenv(lf.ENV_MODEL, "some-model")
    url, model, _ = lf.resolve_local_fallback_target()
    assert url == LOCAL
    assert model == "some-model"


def test_returns_none_when_nothing_is_configured(monkeypatch):
    """No baked-in model and no baked-in remote default: unconfigured resolves to None
    and the caller emits the original denial."""
    monkeypatch.delenv(lf.ENV_URL, raising=False)
    monkeypatch.delenv(lf.ENV_MODEL, raising=False)
    assert lf.resolve_local_fallback_target() is None


def test_env_url_without_a_model_is_not_enough(monkeypatch):
    monkeypatch.setenv(lf.ENV_URL, LOCAL)
    monkeypatch.delenv(lf.ENV_MODEL, raising=False)
    assert lf.resolve_local_fallback_target() is None


def test_injected_resolver_supplies_a_local_target():
    got = lf.resolve_local_fallback_target(
        resolver=lambda: ("http://localhost:11434/api/chat", "local-model", {}))
    assert got is not None
    url, model, headers = got
    assert eg.is_local_endpoint(url)
    assert model == "local-model"
    assert headers == {}


def test_injected_resolver_non_local_target_is_dropped():
    """The host's own endpoint registry is not trusted to be local — it is re-checked."""
    got = lf.resolve_local_fallback_target(resolver=lambda: (CLOUD, "cloud-model", {}))
    assert got is None


def test_injected_resolver_deceptive_hostname_is_dropped():
    got = lf.resolve_local_fallback_target(
        resolver=lambda: ("http://127.0.0.1.evil.com/v1", "m", {}))
    assert got is None


def test_env_model_overrides_resolver_model(monkeypatch):
    monkeypatch.setenv(lf.ENV_MODEL, "pinned-model")
    url, model, _ = lf.resolve_local_fallback_target(
        resolver=lambda: ("http://localhost:11434/api/chat", "registry-model", {}))
    assert model == "pinned-model"


def test_resolver_exception_returns_none():
    def boom():
        raise RuntimeError("registry down")
    assert lf.resolve_local_fallback_target(resolver=boom) is None


def test_is_acceptable_target_tracks_gateway_locality(monkeypatch):
    assert lf.is_acceptable_target("http://localhost:11434") is True
    assert lf.is_acceptable_target(CLOUD) is False
    assert lf.is_acceptable_target("") is False
    assert lf.is_acceptable_target(None) is False
    # It defers to the gateway, so the fleet-host allowlist extends it too.
    assert lf.is_acceptable_target("http://build-node:11434") is False
    monkeypatch.setenv("EGRESS_GUARD_FLEET_HOSTS", "build-node")
    assert lf.is_acceptable_target("http://build-node:11434") is True
