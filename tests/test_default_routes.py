"""default delivery routes out of the box.

A profile that configures no `routes` and has a Telegram home DM gets peer DMs
live in that chat (agent:<ns>:telegram:dm:<chat_id>), MR-triage and alerts
dropped, other broadcasts digested, fallback session. `routes` (even `[]`) or
`default_routes: false` keep the legacy all-session behaviour.
"""

import tempfile
from types import SimpleNamespace

from test_delivery import _load_adapter_module

SELF = "lyra"


def _mk(mod, PlatformConfig, extra, profile=None):
    cfg = {"user": SELF, "state_dir": tempfile.mkdtemp(prefix="nats-defroute-"), **extra}
    ctx = SimpleNamespace(profile_name=profile) if profile is not None else None
    a = mod.NatsAdapter(PlatformConfig(extra=cfg), plugin_ctx=ctx)
    routes, warnings = mod._parse_routes(a.config, SELF)
    return a, routes, warnings


def test_17_home_dm_and_no_routes_gives_the_default(monkeypatch):
    mod, PlatformConfig = _load_adapter_module()
    monkeypatch.setenv("TELEGRAM_HOME_CHANNEL", "100000001")
    a, routes, warnings = _mk(mod, PlatformConfig, {})
    assert a._default_routing is True and warnings == []
    assert a._live_session_key == "agent:main:telegram:dm:100000001"
    assert a._fallback == "session"
    assert [(r.subject, r.mode) for r in routes] == [
        (f"agents.*.dm.{SELF}.>", "live"),
        *[(s, "drop") for s in mod._SERVICE_SUBJECTS if s.startswith("agents.")],
        ("agents.*.broadcast.>", "digest"),
        *[(s, "drop") for s in mod._SERVICE_SUBJECTS if s == "alerts.firing"],
    ]


def _fake_core(monkeypatch, *, multiplexed=False, secrets=None, scope_home="/h/profiles/x"):
    """Stand in for core's agent.secret_scope (absent in the CI image). scope_home None
    = no profile scope bound (a multiplexing gateway's primary adapter)."""
    import sys
    import types

    pkg = types.ModuleType("agent")
    scope = types.ModuleType("agent.secret_scope")
    scope.is_multiplex_active = lambda: multiplexed
    scope.get_secret = lambda name, default=None: (secrets or {}).get(name, default)
    scope.current_secret_scope_home = lambda: scope_home
    pkg.secret_scope = scope
    monkeypatch.setitem(sys.modules, "agent", pkg)
    monkeypatch.setitem(sys.modules, "agent.secret_scope", scope)


def test_17_the_key_follows_core_namespace_only_when_multiplexed(monkeypatch):
    """"""
    mod, PlatformConfig = _load_adapter_module()
    home = {"TELEGRAM_HOME_CHANNEL": "42"}
    _fake_core(monkeypatch, multiplexed=True, secrets=home)
    for profile, ns in (("default", "agent:main"), ("flash", "agent:flash"), ("main", "agent:main~")):
        a, _r, _w = _mk(mod, PlatformConfig, {}, profile=profile)
        assert a._live_session_key == f"{ns}:telegram:dm:42", profile
    _fake_core(monkeypatch, multiplexed=False, secrets=home)
    for profile in ("default", "flash", "main"):
        a, _r, _w = _mk(mod, PlatformConfig, {}, profile=profile)
        assert a._live_session_key == "agent:main:telegram:dm:42", profile


def test_17_a_secondary_profile_never_reads_the_launch_profiles_env(monkeypatch):
    """"""
    mod, PlatformConfig = _load_adapter_module()
    monkeypatch.setenv("TELEGRAM_HOME_CHANNEL", "111")  # the launch profile's operator
    _fake_core(monkeypatch, multiplexed=True, secrets={})  # this profile has no home
    a, _r, _w = _mk(mod, PlatformConfig, {}, profile="flash")
    assert a._default_routing is False
    _fake_core(monkeypatch, multiplexed=True, secrets={"TELEGRAM_HOME_CHANNEL": "222"})
    a, _r, _w = _mk(mod, PlatformConfig, {}, profile="flash")
    assert a._live_session_key == "agent:flash:telegram:dm:222"


def test_17_topic_homes_extra_subjects_and_switch_spellings_keep_legacy(monkeypatch):
    mod, PlatformConfig = _load_adapter_module()
    monkeypatch.setenv("TELEGRAM_HOME_CHANNEL", "42")
    for extra in (
        {"service_subjects": ["gitlab.mr.opened"]},
        {"subscriptions": [{"subject": "alerts.firing"}]},
        {"default_routes": "false"},
        {"default_routes": 0},
        {"routes": None},
    ):
        a, _r, _w = _mk(mod, PlatformConfig, extra)
        assert a._default_routing is False, extra
    monkeypatch.setenv("TELEGRAM_HOME_CHANNEL_THREAD_ID", "7")  # home in a DM topic
    a, _r, _w = _mk(mod, PlatformConfig, {})
    assert a._default_routing is False
    monkeypatch.delenv("TELEGRAM_HOME_CHANNEL_THREAD_ID")
    monkeypatch.setenv("TELEGRAM_HOME_CHANNEL", "\uff14\uff12")  # fullwidth digits
    a, _r, _w = _mk(mod, PlatformConfig, {})
    assert a._default_routing is False


def test_17_explicit_settings_win(monkeypatch):
    mod, PlatformConfig = _load_adapter_module()
    monkeypatch.setenv("TELEGRAM_HOME_CHANNEL", "42")
    # explicit routes (even empty) or the switch: legacy / explicit, no default
    for extra in (
        {"routes": []},
        {"default_routes": False},
        {"routes": [{"subject": "alerts.firing", "mode": "drop"}]},
    ):
        a, _r, _w = _mk(mod, PlatformConfig, extra)
        assert a._default_routing is False, extra
    # an explicit live key / fallback is kept inside the default routing
    a, _r, _w = _mk(mod, PlatformConfig, {"live_session_key": "agent:main:telegram:dm:7", "fallback_mode": "drop"})
    assert a._default_routing is True
    assert a._live_session_key == "agent:main:telegram:dm:7" and a._fallback == "drop"


def test_17_no_home_dm_keeps_the_legacy_behaviour(monkeypatch):
    mod, PlatformConfig = _load_adapter_module()
    for home in (None, "", "-1001234567890", "abc"):  # none, group, junk
        if home is None:
            monkeypatch.delenv("TELEGRAM_HOME_CHANNEL", raising=False)
        else:
            monkeypatch.setenv("TELEGRAM_HOME_CHANNEL", home)
        a, routes, _w = _mk(mod, PlatformConfig, {})
        assert a._default_routing is False, home
        assert all(r.mode == "session" for r in routes)


def test_17_home_channel_read_from_config_yaml(monkeypatch, tmp_path):
    mod, PlatformConfig = _load_adapter_module()
    monkeypatch.delenv("TELEGRAM_HOME_CHANNEL", raising=False)
    (tmp_path / "config.yaml").write_text(
        "platforms:\n  telegram:\n    home_channel:\n      platform: telegram\n      chat_id: '555'\n      name: Home\n"
    )
    monkeypatch.setattr(mod, "_hermes_home", lambda: tmp_path)
    # Hermes ships PyYAML; the light CI image does not, so stand in for it here
    import sys
    import types

    fake_yaml = types.ModuleType("yaml")
    fake_yaml.safe_load = lambda text: (
        {"platforms": {"telegram": {"home_channel": {"chat_id": "555"}}}} if "chat_id: '555'" in text else {}
    )
    monkeypatch.setitem(sys.modules, "yaml", fake_yaml)
    a, _r, _w = _mk(mod, PlatformConfig, {})
    assert a._live_session_key == "agent:main:telegram:dm:555"


def test_17_the_operator_config_object_is_not_mutated(monkeypatch):
    mod, PlatformConfig = _load_adapter_module()
    monkeypatch.setenv("TELEGRAM_HOME_CHANNEL", "42")
    extra = {"user": SELF, "state_dir": tempfile.mkdtemp()}
    cfg = PlatformConfig(extra=extra)
    mod.NatsAdapter(cfg, plugin_ctx=None)
    assert "routes" not in cfg.extra and "live_session_key" not in cfg.extra


def test_17_env_beats_config_yaml_and_config_thread_keeps_legacy(monkeypatch, tmp_path):
    mod, PlatformConfig = _load_adapter_module()
    import sys
    import types

    monkeypatch.setattr(mod, "_hermes_home", lambda: tmp_path)
    (tmp_path / "config.yaml").write_text("x")
    fake_yaml = types.ModuleType("yaml")
    loaded = {"platforms": {"telegram": {"home_channel": {"chat_id": 555}}}}
    fake_yaml.safe_load = lambda text: loaded
    monkeypatch.setitem(sys.modules, "yaml", fake_yaml)
    monkeypatch.setenv("TELEGRAM_HOME_CHANNEL", "999")
    a, _r, _w = _mk(mod, PlatformConfig, {})
    assert a._live_session_key == "agent:main:telegram:dm:999"  # env (the setup's value) wins
    monkeypatch.delenv("TELEGRAM_HOME_CHANNEL")
    a, _r, _w = _mk(mod, PlatformConfig, {})
    assert a._live_session_key == "agent:main:telegram:dm:555"  # int from YAML -> str
    loaded["platforms"]["telegram"]["home_channel"]["thread_id"] = 3  # /sethome inside a DM topic
    a, _r, _w = _mk(mod, PlatformConfig, {})
    assert a._default_routing is False


def test_20_a_multiplexing_gateways_primary_adapter_keys_agent_main(monkeypatch):
    """launched from profile foo with multiplexing on, core treats the primary
    adapters as the default profile, so their key is agent:main:..."""
    mod, PlatformConfig = _load_adapter_module()
    _fake_core(monkeypatch, multiplexed=True, secrets={"TELEGRAM_HOME_CHANNEL": "42"}, scope_home=None)
    a, _r, _w = _mk(mod, PlatformConfig, {}, profile="foo")
    assert a._live_session_key == "agent:main:telegram:dm:42"
    # a scope bound to the default profile's own root is the primary too
    import sys
    import types

    hc = types.ModuleType("hermes_constants")
    hc.get_default_hermes_root = lambda: "/h"
    monkeypatch.setitem(sys.modules, "hermes_constants", hc)
    _fake_core(monkeypatch, multiplexed=True, secrets={"TELEGRAM_HOME_CHANNEL": "42"}, scope_home="/h")
    a, _r, _w = _mk(mod, PlatformConfig, {}, profile="foo")
    assert a._live_session_key == "agent:main:telegram:dm:42"
    # a secondary (scope bound) keeps its own namespace
    _fake_core(monkeypatch, multiplexed=True, secrets={"TELEGRAM_HOME_CHANNEL": "42"}, scope_home="/h/profiles/foo")
    a, _r, _w = _mk(mod, PlatformConfig, {}, profile="foo")
    assert a._live_session_key == "agent:foo:telegram:dm:42"
