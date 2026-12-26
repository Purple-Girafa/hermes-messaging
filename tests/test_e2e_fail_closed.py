"""e2e asked for but impossible to set up: the adapter refuses to connect.

Before this, the adapter logged one warning and connected, so messages to ``write: true``
peers went out unencrypted and ``require_from`` peers were not enforced.
"""

from __future__ import annotations

import asyncio

import pytest
import test_delivery
from gateway_stubs import _load_adapter_module
from test_adapter_behavior import RecordingNatsClient
from test_delivery import _adapter, _deliver

ASKED = {"enabled": True, "peers": {"atlas": {"write": True, "require_from": True}}}


def _missing_module(mod, monkeypatch):
    for name in ("parse_e2e_config", "E2EState"):
        monkeypatch.setattr(mod, name, None)


def _init_error(mod, monkeypatch):
    def broken(**_kwargs):
        raise RuntimeError("state cannot be built")

    monkeypatch.setattr(mod, "E2EState", broken)


def _parse_error(mod, monkeypatch):
    def broken(_raw):
        raise RuntimeError("block cannot be read")

    monkeypatch.setattr(mod, "parse_e2e_config", broken)


def _connect(tmp_path, monkeypatch, e2e, break_it):
    mod, PlatformConfig = _load_adapter_module()
    mod.NATS_AVAILABLE = True
    mod.NATS = RecordingNatsClient
    RecordingNatsClient.last_instance = None
    monkeypatch.delenv("NATS_URLS", raising=False)
    monkeypatch.delenv("NATS_URL", raising=False)
    monkeypatch.setenv("NATS_PASS", "not-a-real-password")
    if break_it is not None:
        break_it(mod, monkeypatch)
    extra = {"user": "pegasus", "url": "nats://example.invalid:4222", "state_dir": str(tmp_path / "state")}
    if e2e is not None:
        extra["e2e"] = e2e
    adapter = mod.NatsAdapter(PlatformConfig(extra=extra))

    async def run():
        ok = await adapter.connect()
        if adapter._heartbeat_task:
            adapter._heartbeat_task.cancel()
        return ok

    return adapter, asyncio.run(run())


@pytest.mark.parametrize("break_it", [_missing_module, _init_error, _parse_error])
@pytest.mark.parametrize("e2e", [ASKED, "not-a-mapping"])
def test_e2e_asked_for_but_unavailable_refuses_to_connect(tmp_path, monkeypatch, break_it, e2e):
    if e2e == "not-a-mapping" and break_it is not _missing_module:
        pytest.skip("a readable module clamps a junk block to disabled; only a missing one cannot tell")
    adapter, ok = _connect(tmp_path, monkeypatch, e2e, break_it)
    assert ok is False
    kind, message, retryable = adapter.fatal_errors[-1]
    assert (kind, retryable) == ("bad_config", False)
    assert "e2e" in message and "refusing to connect" in message
    assert RecordingNatsClient.last_instance is None and adapter._nc is None


@pytest.mark.parametrize("e2e", [None, {}, {"enabled": False}, {"peers": {"atlas": {"write": True}}}])
def test_e2e_not_switched_on_connects_without_the_module(tmp_path, monkeypatch, e2e):
    adapter, ok = _connect(tmp_path, monkeypatch, e2e, _missing_module)
    assert ok is True and not adapter.fatal_errors


def test_e2e_switched_on_with_the_module_connects(tmp_path, monkeypatch):
    pytest.importorskip("e2e_stamp")
    adapter, ok = _connect(tmp_path, monkeypatch, ASKED, None)
    assert ok is True and adapter._e2e is not None


def _without_sealing(e2e):
    """An adapter with e2e on whose seal/open module did not load."""
    mod, adapter, _state = _adapter(extra={"e2e": e2e})
    return mod, adapter


@pytest.mark.parametrize(
    "frame",
    [{"text": "plain", "from": "atlas"}, {"v": 1, "enc": "xkv1", "from": "atlas", "box": "AAAA", "text": "plain"}],
)
def test_without_the_seal_module_nothing_from_a_require_from_peer_is_delivered(monkeypatch, frame):
    pytest.importorskip("e2e_stamp")
    loader = test_delivery._load_adapter_module

    def load_without_wire():
        mod, config = loader()
        mod._e2e_wire, mod._E2E_WIRE_MISSING = None, "nacl"
        return mod, config

    monkeypatch.setattr(test_delivery, "_load_adapter_module", load_without_wire)
    mod, adapter = _without_sealing(ASKED)
    assert adapter._e2e is not None
    subject = f"agents.atlas.dm.{adapter._user}.note"
    _deliver(adapter, mod, subject, frame)
    assert adapter._plugin_ctx.injected == [] and adapter.handled_events == []
    # Positive control: the same frame shape from a peer without require_from arrives.
    _deliver(adapter, mod, f"agents.borealis.dm.{adapter._user}.note", {"text": "plain", "from": "borealis"})
    assert "plain" in str(adapter._plugin_ctx.injected) + str(adapter.handled_events)


def test_the_partial_case_is_warned_once_and_names_the_missing_part(monkeypatch, caplog):
    pytest.importorskip("e2e_stamp")
    loader = test_delivery._load_adapter_module

    def load_without_wire():
        mod, config = loader()
        mod._e2e_wire, mod._E2E_WIRE_MISSING = None, "nacl"
        return mod, config

    monkeypatch.setattr(test_delivery, "_load_adapter_module", load_without_wire)
    _without_sealing(ASKED)
    said = [r.getMessage() for r in caplog.records if "cannot seal or open" in r.getMessage()]
    assert len(said) == 1 and "'nacl' is missing" in said[0]
