"""_env_enablement must seed only what the environment sets."""

import pytest
from test_adapter_behavior import _load_adapter_module

ENV_KEYS = ("NATS_URL", "NATS_USER", "NATS_PASS")


@pytest.fixture
def mod(monkeypatch):
    for k in ENV_KEYS:
        monkeypatch.delenv(k, raising=False)
    module, _ = _load_adapter_module()
    return module


def test_no_env_seeds_nothing(mod):
    assert mod._env_enablement() is None


def test_seed_never_overrides_a_yaml_user_unless_env_sets_one(mod):
    extra = {"user": "nova", "urls": ["tls://nats.invalid:4222"]}
    extra.update(mod._env_enablement() or {})  # what Hermes does
    assert extra["user"] == "nova"
    assert "url" not in extra


def test_env_user_and_url_are_seeded(mod, monkeypatch):
    monkeypatch.setenv("NATS_USER", "nova")
    monkeypatch.setenv("NATS_URL", "tls://nats.invalid:4222")
    assert mod._env_enablement() == {"url": "tls://nats.invalid:4222", "user": "nova"}


def test_nats_pass_alone_seeds_nothing_and_keeps_a_yaml_user(mod, monkeypatch):
    monkeypatch.setenv("NATS_PASS", "x")
    assert mod._env_enablement() is None
    extra = {"user": "nova"}
    extra.update(mod._env_enablement() or {})
    assert extra["user"] == "nova"


def test_creds_still_default_the_user_when_nothing_sets_one(mod, monkeypatch):
    pytest.importorskip("site_defaults")  # asserts this installation's own defaults
    monkeypatch.setenv("NATS_PASS", "x")
    cfg = type("Cfg", (), {"enabled": True, "extra": {}, "token": None, "api_key": None})()
    _url, user, _pw, _ts = mod._get_creds(cfg)
    assert user == mod._DEFAULT_USER


def test_empty_env_values_count_as_unset(mod, monkeypatch):
    monkeypatch.setenv("NATS_USER", "")
    monkeypatch.setenv("NATS_URL", "")
    assert mod._env_enablement() is None


def test_register_declares_the_allowlist_env(mod):
    seen = {}

    class Ctx:
        def register_platform(self, **kw):
            seen.update(kw)

        def __getattr__(self, name):  # register_tools and friends: no-ops
            return lambda *a, **k: None

    mod.register(Ctx())
    assert seen["allowed_users_env"] == "NATS_ALLOWED_USERS"
    assert seen["env_enablement_fn"] is mod._env_enablement


def test_platform_hint_steers_elevation_requests_to_notify_to(mod):
    pytest.importorskip("elevation_notify")
    seen = {}

    class Ctx:
        def register_platform(self, **kw):
            seen.update(kw)

        def __getattr__(self, name):
            return lambda *a, **k: None

    mod.register(Ctx())
    hint = seen["platform_hint"]
    assert "notify_to=" in hint
    assert "elevation_outcome" in hint
    assert "Do NOT poll mcp_check_elevation" in hint
