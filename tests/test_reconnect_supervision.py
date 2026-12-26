"""the adapter must never stay disconnected after a terminal close.

The mechanism, reproduced here against the REAL nats-py client (2.16, pinned in
uv.lock) and a tiny in-process NATS server:

1. the server sends ``-ERR`` (an expired or refused credential) while the
   socket is congested (the flusher is parked in ``drain()``, and a later
   publish is still pending);
2. nats-py's ``_process_err`` closes the client in a fire-and-forget task
   (``asyncio.create_task(self._close(...))``);
3. ``_close`` sets ``CLOSED`` first, then flushes the pending bytes with
   ``await self._transport.drain()``, which raises on the dead socket. The task
   dies BEFORE it reaches ``disconnected_cb`` / ``closed_cb``;
4. the adapter's only route back was ``closed_cb`` -> ``_on_nc_closed`` ->
   failover. It never fires, and a CLOSED client never reconnects in place.

These tests drive that path end to end and then the supervision that fixes it:
a watchdog that notices a dead client without any callback, a jittered bounded
backoff that never gives up, an explicit health state, and a token refresh loop
that no exception can kill.
"""

import asyncio
import gc
import json
import tempfile

import pytest
from test_adapter_behavior import _load_adapter_module

SELF = "pegasus"
nats_client = pytest.importorskip("nats.aio.client")


# ---------------------------------------------------------------------------
# A minimal NATS server: INFO, CONNECT (optionally checked), PING/PONG, and a
# way to send -ERR down a chosen connection.
# ---------------------------------------------------------------------------


class MiniNats:
    def __init__(self, token_ok=None):
        self.token_ok = token_ok  # None = accept anything
        self.connects = []  # parsed CONNECT bodies, in order
        self.writers = []  # the live connections, in order
        self._server = None
        self.port = 0

    async def start(self):
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    @property
    def url(self):
        return f"nats://127.0.0.1:{self.port}"

    async def stop(self):
        for w in self.writers:
            w.close()
        self._server.close()

    async def _handle(self, reader, writer):
        info = {"server_id": "mini", "version": "2.10.0", "proto": 1, "max_payload": 1048576, "headers": True}
        writer.write(b"INFO " + json.dumps(info).encode() + b"\r\n")
        await writer.drain()
        try:
            while True:
                line = await reader.readline()
                if not line:
                    break
                if line.startswith(b"CONNECT "):
                    body = json.loads(line[len(b"CONNECT ") :])
                    self.connects.append(body)
                    if self.token_ok is not None and not self.token_ok(body.get("auth_token")):
                        writer.write(b"-ERR 'Authorization Violation'\r\n")
                        await writer.drain()
                        writer.close()
                        return
                    self.writers.append(writer)
                elif line.startswith(b"PING"):
                    writer.write(b"PONG\r\n")
                    await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass

    async def send_err(self, text="'Authorization Violation'"):
        # Authorization Violation hits terminal _close(Client.CLOSED) on both
        # nats-py 2.16 and 2.17+ (2.17 moved Authentication Expired to in-place
        # reconnect via _process_op_err).
        w = self.writers[-1]
        w.write(f"-ERR {text}\r\n".encode())
        await w.drain()


async def _congest_then_err(server, nc):
    """Steps 1-3 of the module docstring, on a real nats-py client: the flusher
    parks in drain(), a second publish stays pending, then the server -ERRs."""
    calls = {"n": 0}

    async def congested_drain():
        calls["n"] += 1
        if calls["n"] == 1:
            await asyncio.Event().wait()  # socket backpressure: never drains
        raise ConnectionResetError("Connection lost")

    nc._transport.drain = congested_drain
    await nc.publish("agents.pegasus.heartbeat", b"1")
    await asyncio.sleep(0.05)  # the flusher is now parked in drain()
    await nc.publish("agents.pegasus.heartbeat", b"2")  # pending > 0
    await server.send_err()


async def _until(pred, timeout=5.0, step=0.02):
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if pred():
            return True
        await asyncio.sleep(step)
    return pred()


def _quiet_unretrieved(loop, seen):
    def handler(_loop, ctx):
        seen.append(ctx.get("message", ""))

    loop.set_exception_handler(handler)


# ---------------------------------------------------------------------------
# 1. The nats-py fact the fix depends on (a contract pin, not the fix itself).
# ---------------------------------------------------------------------------


def test_nats_py_closes_without_callbacks_when_close_hits_a_dead_socket():
    """"""

    async def go():
        seen = []
        _quiet_unretrieved(asyncio.get_running_loop(), seen)
        server = await MiniNats().start()
        events = {"closed": 0, "disconnected": 0}

        async def closed():
            events["closed"] += 1

        async def disconnected():
            events["disconnected"] += 1

        nc = nats_client.Client()
        await nc.connect(
            servers=[server.url],
            closed_cb=closed,
            disconnected_cb=disconnected,
            max_reconnect_attempts=-1,
            reconnect_time_wait=0.1,
        )
        await _congest_then_err(server, nc)
        await asyncio.sleep(0.5)
        gc.collect()
        await asyncio.sleep(0.05)
        await server.stop()
        return nc.is_closed, events, seen

    is_closed, events, seen = asyncio.run(go())
    assert is_closed is True
    assert events == {"closed": 0, "disconnected": 0}
    assert any("never retrieved" in s for s in seen)


# ---------------------------------------------------------------------------
# 2. The adapter end to end.
# ---------------------------------------------------------------------------


def _static_adapter(monkeypatch, url, **extra):
    mod, PlatformConfig = _load_adapter_module()
    monkeypatch.delenv("NATS_URLS", raising=False)
    monkeypatch.setenv("NATS_PASS", "test-pass")
    mod.NATS = nats_client.Client
    mod.NATS_AVAILABLE = True
    cfg = {"user": SELF, "urls": [url], "state_dir": tempfile.mkdtemp(), **extra}
    adapter = mod.NatsAdapter(PlatformConfig(extra=cfg))
    adapter._watchdog_interval_s = 0.05  # test seam: production checks every 10 s
    return mod, adapter


def test_adapter_reconnects_after_a_close_that_skipped_closed_cb(monkeypatch):
    async def go():
        seen = []
        _quiet_unretrieved(asyncio.get_running_loop(), seen)
        server = await MiniNats().start()
        mod, adapter = _static_adapter(monkeypatch, server.url)
        assert await adapter.connect() is True
        first = adapter._nc
        await _congest_then_err(server, first)
        assert await _until(lambda: first.is_closed, 2.0)
        back = await _until(lambda: adapter._nc is not None and adapter._nc.is_connected, 5.0)
        connects = len(server.connects)
        await adapter.disconnect()
        await server.stop()
        return back, connects, first

    back, connects, first = asyncio.run(go())
    assert back, "adapter stayed disconnected after nats-py closed without calling closed_cb"
    assert connects == 2  # one fresh CONNECT, not a storm


def test_adapter_recovers_after_authentication_expired_err(monkeypatch):
    """Whether nats-py closes terminally (<=2.16) or reconnects in place (2.17+)
    on -ERR 'Authentication Expired', the adapter ends connected and healthy."""

    async def go():
        server = await MiniNats().start()
        mod, adapter = _static_adapter(monkeypatch, server.url)
        assert await adapter.connect() is True
        await server.send_err("'Authentication Expired'")
        back = await _until(
            lambda: len(server.connects) >= 2 and adapter._nc is not None and adapter._nc.is_connected,
            5.0,
        )
        healthy = adapter._health.snapshot()["healthy"]
        connects = len(server.connects)
        await adapter.disconnect()
        await server.stop()
        return back, healthy, connects

    back, healthy, connects = asyncio.run(go())
    assert back, "adapter did not reconnect after Authentication Expired"
    assert healthy is True
    assert connects == 2


# ---------------------------------------------------------------------------
# 3. Supervision primitives (nats_supervisor.py).
# ---------------------------------------------------------------------------


def _sup():
    import importlib.util
    from pathlib import Path

    here = Path(__file__).parent
    for cand in (here / "nats_supervisor.py", here.parent / "nats_supervisor.py"):
        if cand.exists():
            spec = importlib.util.spec_from_file_location("nats_supervisor_under_test", cand)
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            return m
    raise AssertionError("nats_supervisor.py not found")


def test_backoff_doubles_with_jitter_inside_floor_and_cap():
    sup = _sup()
    top = sup.Backoff(base=1.0, cap=60.0, rng=lambda: 1.0)
    assert [top.next() for _ in range(9)] == [1, 2, 4, 8, 16, 32, 60, 60, 60]
    low = sup.Backoff(base=1.0, cap=60.0, rng=lambda: 0.0)
    assert [low.next() for _ in range(9)] == [0.5, 1, 2, 4, 8, 16, 30, 30, 30]
    b = sup.Backoff(base=1.0, cap=60.0)
    for _ in range(200):  # never zero, never above the cap, never gives up
        assert 0.5 <= b.next() <= 60.0
    b.reset()
    assert b.next() <= 1.0


def test_health_reports_each_transition_once():
    sup = _sup()
    h = sup.Health(unhealthy_after=3, clock=lambda: 42.0)
    assert [h.record_failure(f"e{i}") for i in range(5)] == [False, False, True, False, False]
    snap = h.snapshot()
    assert snap["healthy"] is False and snap["consecutive_failures"] == 5 and snap["reason"] == "e4"
    assert h.record_success() is True and h.record_success() is False
    assert h.snapshot()["healthy"] is True and h.snapshot()["consecutive_failures"] == 0


def test_client_is_dead_only_for_none_or_closed():
    sup = _sup()

    class C:
        def __init__(self, closed):
            self.is_closed = closed

    assert sup.client_is_dead(None) and sup.client_is_dead(C(True))
    assert not sup.client_is_dead(C(False))


# ---------------------------------------------------------------------------
# 4. Failover: persistent failure keeps retrying, marks unhealthy, recovers.
# ---------------------------------------------------------------------------


class _FlakyClient:
    """A NATS stand-in whose connect fails until ``state['up']``."""

    state = {"up": False, "connects": 0, "exc": OSError}

    def __init__(self):
        self.is_connected = False
        self.is_closed = False
        self.connected_url = None

    async def connect(self, **kwargs):
        type(self).state["connects"] += 1
        type(self).state["kwargs"] = kwargs
        if not type(self).state["up"]:
            raise type(self).state["exc"]("refused: password=hunter2-should-never-be-logged")
        self.is_connected = True
        self.connected_url = kwargs["servers"][0]

    async def subscribe(self, subject, cb):
        return subject

    async def close(self):
        self.is_connected = False
        self.is_closed = True


def _flaky_adapter(monkeypatch, up_after, stop_after=None):
    mod, PlatformConfig = _load_adapter_module()
    monkeypatch.setenv("NATS_PASS", "test-pass")
    monkeypatch.delenv("NATS_URLS", raising=False)
    _FlakyClient.state = {"up": False, "connects": 0, "exc": OSError}
    mod.NATS = _FlakyClient
    mod.NATS_AVAILABLE = True
    adapter = mod.NatsAdapter(
        PlatformConfig(extra={"user": SELF, "urls": ["nats://a:4222"], "state_dir": tempfile.mkdtemp()})
    )
    adapter._rng = lambda: 1.0
    adapter._servers = ["nats://a:4222"]  # what connect() would have set
    marks = {"degraded": 0, "connected": 0}
    adapter._mark_degraded = lambda: marks.__setitem__("degraded", marks["degraded"] + 1)
    adapter._mark_connected = lambda **_: marks.__setitem__("connected", marks["connected"] + 1)
    delays = []
    real_sleep = asyncio.sleep

    async def rec_sleep(d):
        delays.append(d)
        if len(delays) >= up_after:
            _FlakyClient.state["up"] = True
        if stop_after is not None and len(delays) >= stop_after:
            raise asyncio.CancelledError
        await real_sleep(0)

    monkeypatch.setattr(mod.asyncio, "sleep", rec_sleep)
    return mod, adapter, marks, delays


def test_persistent_failure_backs_off_to_the_cap_marks_unhealthy_once_then_recovers(monkeypatch, caplog):
    mod, adapter, marks, delays = _flaky_adapter(monkeypatch, up_after=9)
    with caplog.at_level("WARNING"):
        asyncio.run(adapter._failover_loop())
    assert delays == [1, 2, 4, 8, 16, 32, 60, 60, 60]  # jitter top (rng=1.0), capped, no give-up
    assert _FlakyClient.state["connects"] == 10
    errors = [r for r in caplog.records if r.levelname == "ERROR" and "UNHEALTHY" in r.getMessage()]
    assert len(errors) == 1 and marks["degraded"] == 1  # one page-worthy line per outage
    assert adapter._health.snapshot()["healthy"] is True and marks["connected"] == 1
    assert adapter._nc.is_connected
    text = caplog.text
    assert "hunter2" not in text and "OSError" in text  # exception TYPE only, never its text


def test_unhealthy_is_reported_in_status_while_retrying(monkeypatch):
    mod, adapter, marks, delays = _flaky_adapter(monkeypatch, up_after=10**9, stop_after=7)
    asyncio.run(adapter._failover_loop())  # ends only because the 7th sleep is cancelled
    health = adapter.status()["health"]
    assert health["healthy"] is False and health["consecutive_failures"] == 7
    assert "OSError" in health["reason"] and "hunter2" not in health["reason"]


def test_failover_refills_an_empty_token_cache_before_connecting(monkeypatch):
    """A CONNECT with no token can only be refused: refresh first, and count a
    failed refresh as a failed attempt (backing off) without touching NATS."""
    mod, adapter, marks, delays = _flaky_adapter(monkeypatch, up_after=10**9)
    _FlakyClient.state["up"] = True
    fetches = {"n": 0}

    class TS:
        def current(self):
            return "jwt" if fetches["n"] >= 3 else None

        present = current

        async def refresh_now(self):
            fetches["n"] += 1
            return fetches["n"] >= 3

    adapter._token_source = TS()
    asyncio.run(adapter._failover_loop())
    assert fetches["n"] == 3 and len(delays) == 2  # two failed refreshes, backed off
    assert _FlakyClient.state["connects"] == 1  # NATS only once a token existed


# ---------------------------------------------------------------------------
# 5. Watchdog: callback-free detection, survives its own errors, no double rebuild.
# ---------------------------------------------------------------------------


def _watch_adapter():
    mod, PlatformConfig = _load_adapter_module()
    adapter = mod.NatsAdapter(PlatformConfig(extra={"user": SELF, "state_dir": tempfile.mkdtemp()}))
    adapter._user = SELF
    adapter._watchdog_interval_s = 0.01
    return mod, adapter


def test_watchdog_survives_an_exception_in_its_check():
    mod, adapter = _watch_adapter()
    calls = {"n": 0}

    def tick():
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("boom")

    adapter._watchdog_tick = tick

    async def go():
        t = asyncio.ensure_future(adapter._watchdog_loop())
        await _until(lambda: calls["n"] >= 3, 2.0)
        t.cancel()
        await asyncio.gather(t, return_exceptions=True)
        return t

    t = asyncio.run(go())
    assert calls["n"] >= 3 and t.done() and t.exception() is None


def test_watchdog_starts_one_failover_for_a_closed_client_and_none_while_rebuilding():
    mod, adapter = _watch_adapter()
    started = []

    async def fake_failover():
        started.append(1)
        await asyncio.sleep(10)

    adapter._failover_loop = fake_failover

    class Closed:
        is_closed = True
        is_connected = False

    async def go():
        adapter._nc = Closed()
        adapter._watchdog_tick()
        await asyncio.sleep(0)
        adapter._watchdog_tick()  # failover already running: no second rebuild
        adapter._failover_task.cancel()
        await asyncio.gather(adapter._failover_task, return_exceptions=True)
        adapter._jwt_rebuilding = True
        adapter._watchdog_tick()  # the rotator is rebuilding: leave it alone
        adapter._jwt_rebuilding = False
        adapter._closing = True
        adapter._watchdog_tick()  # shutting down: never resurrect
        await asyncio.sleep(0)  # let any (wrongly) started rebuild run and count itself
        if not adapter._failover_task.done():
            adapter._failover_task.cancel()
            await asyncio.gather(adapter._failover_task, return_exceptions=True)
        return len(started)

    assert asyncio.run(go()) == 1


def test_watchdog_marks_a_long_in_place_reconnect_unhealthy_once(caplog):
    mod, adapter = _watch_adapter()
    adapter._unhealthy_after_disconnected_s = 0.0
    adapter._mark_degraded = lambda: None

    class Reconnecting:
        is_closed = False
        is_connected = False

    adapter._nc = Reconnecting()
    with caplog.at_level("ERROR"):
        asyncio.run(_tick_n(adapter, 3))
    assert adapter._health.snapshot()["healthy"] is False
    assert len([r for r in caplog.records if "UNHEALTHY" in r.getMessage()]) == 1


async def _tick_n(adapter, n):
    for _ in range(n):
        adapter._watchdog_tick()


def test_connect_names_the_connection_for_the_connz_alert(monkeypatch):
    mod, adapter, marks, delays = _flaky_adapter(monkeypatch, up_after=10**9)
    _FlakyClient.state["up"] = True

    async def go():
        assert await adapter.connect() is True
        await adapter.disconnect()

    asyncio.run(go())
    assert _FlakyClient.state["kwargs"]["name"] == f"hermes-nats/{SELF}"
    assert adapter._watchdog_task is None  # disconnect stopped the watchdog


# ---------------------------------------------------------------------------
# 6. TokenSource: transient and persistent 502, and a loop nothing can kill.
# ---------------------------------------------------------------------------


class _Stop(Exception):
    pass
