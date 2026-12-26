""""""

from __future__ import annotations

import pytest
from test_adapter_behavior import _load_adapter_module


@pytest.mark.parametrize(
    "extra,env",
    [
        ({"urls": [""], "url": ""}, {}),
        ({"url": "   "}, {}),
        ({}, {"NATS_URLS": " , "}),
        ({}, {"NATS_URL": "  "}),
    ],
)
def test_a_blank_server_is_the_same_clear_error_as_none(monkeypatch, extra, env):
    mod, PlatformConfig = _load_adapter_module()
    monkeypatch.setattr(mod, "_DEFAULT_URL", "")
    for name in ("NATS_URL", "NATS_URLS", "NATS_USER"):
        monkeypatch.delenv(name, raising=False)
    for name, value in {"NATS_PASS": "not-a-real-password", **env}.items():
        monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match="no NATS server is set"):
        mod._get_creds(PlatformConfig(extra={"user": "atlas", **extra}))


def test_a_blank_user_is_the_same_clear_error_as_none(monkeypatch):
    mod, PlatformConfig = _load_adapter_module()
    monkeypatch.delenv("NATS_USER", raising=False)
    monkeypatch.setenv("NATS_PASS", "not-a-real-password")
    with pytest.raises(ValueError, match="no NATS user is set"):
        mod._get_creds(PlatformConfig(extra={"url": "nats://nats.example.invalid:4222", "user": "  "}))


def _registered(mod):
    tools, platform = [], {}

    class Ctx:
        def register_tool(self, **kw):
            tools.append(kw["name"])

        def register_platform(self, **kw):
            platform.update(kw)

        def register_hook(self, *_a, **_k):
            pass

    mod.register(Ctx())
    return tools, platform["platform_hint"]


def test_without_elevation_and_file_modules_nothing_about_them_is_offered(monkeypatch):
    mod, _ = _load_adapter_module()
    monkeypatch.setattr(mod, "_ELEVATION_HINT", "")
    monkeypatch.setattr(mod, "_ft", None)
    tools, hint = _registered(mod)
    assert "nats_send" in tools and not {"nats_elevation_decide", "nats_send_file"} & set(tools)
    assert "elevation" not in hint.lower() and "notify_to" not in hint


def test_with_them_both_tools_and_their_rules_are_offered():
    pytest.importorskip("elevation_notify")
    pytest.importorskip("file_transfer")
    mod, _ = _load_adapter_module()
    tools, hint = _registered(mod)
    assert {"nats_elevation_decide", "nats_send_file"} <= set(tools)
    assert "notify_to" in hint and "nats_elevation_decide" in hint


def test_time_spent_getting_a_credential_comes_out_of_the_connect_budget(tmp_path, monkeypatch):
    mod, PlatformConfig = _load_adapter_module()
    extra = {"user": "atlas", "url": "nats://nats.example.invalid:4222", "state_dir": str(tmp_path)}
    adapter = mod.NatsAdapter(PlatformConfig(extra=extra))
    assert adapter._sweep_budget() == adapter._connect_budget_s
    adapter._credential_s = 15.0
    assert adapter._sweep_budget() == pytest.approx(adapter._connect_budget_s - 15.0)
    adapter._credential_s = 60.0
    assert adapter._sweep_budget() == 5.0  # never so little that a connect cannot happen
