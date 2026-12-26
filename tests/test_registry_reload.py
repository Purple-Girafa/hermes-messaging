"""the live-adapter registry must survive a plugin module reload, and must
only ever answer for the CALLING profile.

Hermes core re-imports a directory plugin as a FRESH module object whenever
anything runs a forced plugin discovery (``discover_plugins(force=True)``):
``PluginManager.discover_and_load(force=True)`` unloads every plugin and
re-runs ``register()``, and ``_load_directory_module`` evicts
``hermes_plugins.<slug>`` (and its submodules, ``turn_state`` included) from
``sys.modules`` before exec'ing the plugin again. Triggers in v0.23.3 include a
TTS / STT / image / video provider miss in a long-lived session
(``tools/tts_tool_plugins.py``, ``tools/transcription_command.py``),
``hermes plugins install/enable/update`` and the gateway's ``reload-plugins``
verb.

Each ``_load_adapter_module()`` call is a separate module object, exactly what
the forced re-discovery produces. A multiplexing gateway also loads one copy
per profile (``hermes_plugins.<slug>__home_<digest>``), so a lookup that is not
keyed by the calling profile's home would hand one profile another's identity.
"""

from __future__ import annotations

import asyncio
import gc
import json
import sys

from test_adapter_behavior import FakeNatsClient, _load_adapter_module
from test_delivery import _adapter

NOT_RUNNING = "NATS adapter is not running in this gateway."
NOT_CONNECTED = "Error: NATS is not connected."


def _profile_adapter(monkeypatch, home):
    """An adapter built inside profile ``home`` (core builds it in that scope)."""
    home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HERMES_HOME", str(home))
    return _adapter()


def _send_from(mod, adapter, args):
    """Run mod.nats_send_tool on an executor thread next to adapter's loop."""

    async def main():
        adapter._loop = asyncio.get_running_loop()
        return await asyncio.get_running_loop().run_in_executor(None, mod.nats_send_tool, args)

    return asyncio.run(main())


def test_status_tool_in_a_reloaded_copy_sees_the_adapter_the_old_copy_registered():
    old, adapter, _ = _adapter()
    new, _ = _load_adapter_module()  # the forced re-discovery's fresh copy
    assert new is not old
    old._set_active_adapter(adapter)
    out = new.nats_status_tool({})
    assert out != NOT_RUNNING, out
    assert json.loads(out)["connected"] is True


def test_send_tool_in_a_reloaded_copy_publishes_through_the_live_adapter():
    old, adapter, _ = _adapter()
    new, _ = _load_adapter_module()
    old._set_active_adapter(adapter)
    out = _send_from(new, adapter, {"peer": "lyra", "text": "still here"})
    assert "Sent DM" in out, out
    subject, payload = adapter._nc.published[-1]
    assert subject == "agents.pegasus.dm.lyra.reply"
    assert payload["text"] == "still here"


def test_session_address_in_a_reloaded_copy_sees_the_old_copys_adapter():
    old, adapter, _ = _adapter()
    new, _ = _load_adapter_module()
    adapter._host_label = "node-b"
    old._set_active_adapter(adapter)
    assert new._own_session_address() == "pegasus/node-b/main"


def test_the_new_copy_follows_the_old_copys_register_and_disconnect():
    old, adapter, _ = _adapter()
    new, _ = _load_adapter_module()
    old._set_active_adapter(adapter)
    assert json.loads(new.nats_status_tool({}))["connected"] is True
    old._clear_active_adapter(adapter)
    assert new.nats_status_tool({}) == NOT_RUNNING
    assert new.nats_send_tool({"peer": "lyra", "text": "x"}) == NOT_CONNECTED


def test_clearing_a_different_instance_keeps_the_live_one_across_copies():
    old, live, _ = _adapter()
    new, stale, _ = _adapter()
    old._set_active_adapter(live)
    new._clear_active_adapter(stale)  # never registered: must not unregister `live`
    assert json.loads(new.nats_status_tool({}))["connected"] is True


# --- different profiles: never another profile's identity ---------------------------------


def test_profile_b_copy_never_sends_through_profile_a_adapter(tmp_path, monkeypatch):
    """"""
    mod_a, a, _ = _profile_adapter(monkeypatch, tmp_path / "a")
    mod_a._set_active_adapter(a)
    mod_b, _ = _load_adapter_module()  # profile B's own copy, no adapter of its own
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "b"))
    assert _send_from(mod_b, a, {"peer": "lyra", "text": "as whom?"}) == NOT_CONNECTED
    assert mod_b.nats_status_tool({}) == NOT_RUNNING
    assert a._nc.published == []


def test_one_copy_two_profiles_each_profile_uses_its_own_adapter(tmp_path, monkeypatch):
    """The open item: tools sent through whichever adapter connected LAST."""
    mod, a, _ = _profile_adapter(monkeypatch, tmp_path / "a")
    (tmp_path / "b").mkdir()
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "b"))
    b = mod.NatsAdapter(type(a.config)(extra=dict(a.config.extra)), plugin_ctx=a._plugin_ctx)  # same copy
    b._user = "rigel"
    b._nc = FakeNatsClient()
    b._routes, b._warnings = mod._parse_routes(b.config, "rigel")
    mod._set_active_adapter(a)
    mod._set_active_adapter(b)  # b connects last
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "a"))
    assert "Sent DM" in _send_from(mod, a, {"peer": "lyra", "text": "from a"})
    assert len(a._nc.published) == 1 and b._nc.published == []
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "c"))  # a profile with no adapter
    assert mod.nats_status_tool({}) == NOT_RUNNING


# --- an adapter dropped without disconnect() ------------------------------------------------


def test_an_adapter_dropped_without_disconnect_does_not_answer_forever():
    mod, adapter, _ = _adapter()
    mod._set_active_adapter(adapter)
    assert json.loads(mod.nats_status_tool({}))["connected"] is True
    del adapter
    gc.collect()
    assert mod.nats_status_tool({}) == NOT_RUNNING


# --- turn state across a reload --------------------------------------------------------


class _HookCtx:
    def __init__(self):
        self.hooks = {}

    def register_hook(self, name, cb, **_kw):
        self.hooks.setdefault(name, []).append(cb)

    def register_tool(self, **_kw):
        pass

    def register_platform(self, **_kw):
        pass


def test_turn_hooks_of_a_reloaded_copy_feed_the_tracker_the_old_adapter_reads(monkeypatch):
    old, _ = _load_adapter_module()
    old.register(_HookCtx())
    # Hermes evicts the plugin's submodules too: the reload gets a fresh turn_state.
    monkeypatch.delitem(sys.modules, "turn_state", raising=False)
    new, _ = _load_adapter_module()
    ctx = _HookCtx()
    new.register(ctx)
    (start,) = ctx.hooks["pre_llm_call"]
    start(session_id="s-main", turn_id="turn-1", parent_session_id="")
    # The adapter built by the old copy phrases receipts from the old copy's tracker.
    assert old._TURN_TRACKER.describe().startswith("a turn is running on this gateway")
    (end,) = ctx.hooks["post_llm_call"]
    end(session_id="s-main", turn_id="turn-1")
    assert old._TURN_TRACKER.describe() == "session idle"
