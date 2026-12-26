"""nats-py needs aiohttp for ws:// and wss:// servers.

Without aiohttp, nats-py does not raise a clear ImportError for a websocket
URL: the connect hangs until something else times out (found on the
main-account public proof,). The adapter therefore refuses up
front, as ``missing_deps``, when any configured server is a websocket URL and
nats-py holds no aiohttp. The probe reads nats-py's own module global (it
imports aiohttp once, at load), so a later pip install needs a gateway restart
and the error is not retryable. The check runs before the token fetch and
before a client is built: no Authentik request and no NATS dial. Servers that
are not websockets (nats://, tls://) never need aiohttp and are never refused.
"""

import asyncio
import sys
import types

from gateway_stubs import _load_adapter_module
from test_adapter_behavior import RecordingNatsClient


def _adapter(tmp_path, monkeypatch, servers, aiohttp_ok):
    """An adapter on plain password sign-in: the guard is the same for every sign-in mode."""
    adapter_mod, PlatformConfig = _load_adapter_module()
    adapter_mod.NATS_AVAILABLE = True
    adapter_mod.NATS = RecordingNatsClient
    monkeypatch.delenv("NATS_URLS", raising=False)
    monkeypatch.delenv("NATS_URL", raising=False)
    monkeypatch.setenv("NATS_PASS", "not-a-real-password")
    monkeypatch.setattr(adapter_mod, "_aiohttp_available", lambda: aiohttp_ok)
    extra = {"user": "pegasus", "urls": servers, "state_dir": str(tmp_path / "state")}
    return adapter_mod, adapter_mod.NatsAdapter(PlatformConfig(extra=extra))


def _cleanup(adapter):
    if adapter._heartbeat_task:
        adapter._heartbeat_task.cancel()
        try:
            asyncio.run(adapter._heartbeat_task)
        except BaseException:
            pass


def test_wss_without_aiohttp_fails_fast_before_any_network(tmp_path, monkeypatch):
    adapter_mod, adapter = _adapter(tmp_path, monkeypatch, ["wss://nats.example.invalid"], aiohttp_ok=False)
    assert asyncio.run(adapter.connect()) is False
    kind, msg, retryable = adapter.fatal_errors[-1]
    assert kind == "missing_deps", (kind, msg)
    assert "aiohttp" in msg and "wss://nats.example.invalid" in msg and "pip install aiohttp" in msg
    assert "RESTART" in msg and "socket servers included" in msg
    # nats-py reads aiohttp once at import: a retry in the same process cannot
    # recover, so this is not retryable.
    assert retryable is False
    assert adapter._nc is None  # refused before any client was built


def test_ws_scheme_any_case_and_mixed_pools_are_checked(tmp_path, monkeypatch):
    for servers in (
        ["ws://nats.example.invalid:8080"],
        ["WSS://nats.example.invalid"],
        ["tls://192.0.2.1:4222", "wss://nats.example.invalid"],  # LAN first, public fallback
    ):
        _mod, adapter = _adapter(tmp_path, monkeypatch, servers, aiohttp_ok=False)
        assert asyncio.run(adapter.connect()) is False, servers
        assert adapter.fatal_errors[-1][0] == "missing_deps", servers


def test_socket_servers_never_need_aiohttp(tmp_path, monkeypatch):
    adapter_mod, adapter = _adapter(tmp_path, monkeypatch, ["tls://192.0.2.1:4222", "nats://192.0.2.2:4222"], False)
    try:
        assert asyncio.run(adapter.connect()) is True
        assert not adapter.fatal_errors or adapter.fatal_errors[-1][0] != "missing_deps"
    finally:
        _cleanup(adapter)


def test_wss_with_aiohttp_connects(tmp_path, monkeypatch):
    adapter_mod, adapter = _adapter(tmp_path, monkeypatch, ["wss://nats.example.invalid"], aiohttp_ok=True)
    try:
        assert asyncio.run(adapter.connect()) is True
        assert adapter._nc.connect_kwargs[-1]["servers"] == ["wss://nats.example.invalid"]
    finally:
        _cleanup(adapter)


def test_nats_urls_env_is_checked_too(tmp_path, monkeypatch):
    """The guard reads the same server list _connect_pools uses (_get_servers),
    so NATS_URLS overriding a socket config is caught."""
    _mod, adapter = _adapter(tmp_path, monkeypatch, ["tls://192.0.2.1:4222"], aiohttp_ok=False)
    monkeypatch.setenv("NATS_URLS", "tls://192.0.2.1:4222, wss://nats.example.invalid")
    assert asyncio.run(adapter.connect()) is False
    kind, msg, _ = adapter.fatal_errors[-1]
    assert kind == "missing_deps" and "wss://nats.example.invalid" in msg


def _probe_with_transport(monkeypatch, transport_module):
    adapter_mod, _ = _load_adapter_module()
    nats_pkg = types.ModuleType("nats")
    aio_pkg = types.ModuleType("nats.aio")
    nats_pkg.aio = aio_pkg
    if transport_module is not None:
        aio_pkg.transport = transport_module
        monkeypatch.setitem(sys.modules, "nats.aio.transport", transport_module)
    else:
        monkeypatch.setitem(sys.modules, "nats.aio.transport", None)  # import raises
    monkeypatch.setitem(sys.modules, "nats", nats_pkg)
    monkeypatch.setitem(sys.modules, "nats.aio", aio_pkg)
    return adapter_mod._aiohttp_available()


def test_probe_reads_nats_py_own_aiohttp_global(monkeypatch):
    """Not the disk: nats-py keeps aiohttp = None when its import failed at
    load (missing package, or a broken multidict), whatever is installed now."""
    with_aiohttp = types.ModuleType("nats.aio.transport")
    with_aiohttp.aiohttp = object()
    assert _probe_with_transport(monkeypatch, with_aiohttp) is True


def test_probe_false_when_nats_py_holds_none(monkeypatch):
    without = types.ModuleType("nats.aio.transport")
    without.aiohttp = None
    assert _probe_with_transport(monkeypatch, without) is False


def test_probe_false_when_transport_cannot_import(monkeypatch):
    assert _probe_with_transport(monkeypatch, None) is False
