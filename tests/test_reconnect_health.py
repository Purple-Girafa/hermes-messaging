"""health must clear on EVERY path back to connected, failures must be
counted on every rebuild path, and a dead client's socket must not leak.

The supervision in test_reconnect_supervision.py marks the adapter unhealthy
after a long in-place reconnect. Before this follow-up only connect() and a
failover success recorded the recovery, so after nats-py reconnected in place
the adapter stayed "unhealthy" and ``hermes status`` stayed on ``retrying``.
"""

import asyncio

from test_reconnect_supervision import (
    MiniNats,
    _congest_then_err,
    _flaky_adapter,
    _FlakyClient,
    _quiet_unretrieved,
    _static_adapter,
    _sup,
    _until,
    _watch_adapter,
)


class _Conn:
    """A client stand-in in a chosen state."""

    def __init__(self, connected=True, closed=False):
        self.is_connected = connected
        self.is_closed = closed
        self.connected_url = "nats://a:4222"


def _count_marks(adapter):
    marks = {"degraded": 0, "connected": 0}
    adapter._mark_degraded = lambda: marks.__setitem__("degraded", marks["degraded"] + 1)
    adapter._mark_connected = lambda **_: marks.__setitem__("connected", marks["connected"] + 1)
    return marks


# ---------------------------------------------------------------------------
# 1. Unhealthy clears on every path back to connected.
# ---------------------------------------------------------------------------


def test_outage_past_the_threshold_then_in_place_reconnect_ends_healthy(monkeypatch):
    """End to end on the real nats-py client: the server drops the socket, nats-py
    reconnects IN PLACE (same client, reconnected_cb), and the watchdog has
    meanwhile marked the adapter unhealthy. It must end healthy, with core's
    ``retrying`` status cleared, and nothing rebuilt."""

    async def go():
        server = await MiniNats().start()
        mod, adapter = _static_adapter(monkeypatch, server.url)
        assert await adapter.connect() is True
        marks = _count_marks(adapter)
        adapter._unhealthy_after_disconnected_s = 0.0  # test seam: production waits 120 s
        first = adapter._nc
        server.writers[-1].close()  # the drop: nats-py starts reconnecting in place
        went_bad = await _until(lambda: not adapter._health.snapshot()["healthy"], 5.0)
        back = await _until(lambda: first.is_connected and adapter._health.snapshot()["healthy"], 8.0)
        result = {
            "went_bad": went_bad,
            "back": back,
            "same_client": adapter._nc is first,
            "marks": dict(marks),
            "health": adapter._health.snapshot(),
        }
        await adapter.disconnect()
        await server.stop()
        return result

    r = asyncio.run(go())
    assert r["went_bad"], "the watchdog never marked the long in-place reconnect unhealthy"
    assert r["same_client"], "an in-place reconnect must not rebuild the client"
    assert r["back"], f"still unhealthy after nats-py reconnected in place: {r['health']}"
    assert r["marks"]["degraded"] == 1 and r["marks"]["connected"] == 1  # retrying set once, cleared once


def test_reconnected_callback_alone_clears_unhealthy():
    """The reconnected_cb path on its own (no watchdog tick in between)."""
    mod, adapter = _watch_adapter()
    marks = _count_marks(adapter)
    adapter._nc = _Conn(connected=True)
    adapter._health.mark_unhealthy("not connected for 130s (nats-py reconnecting)")
    asyncio.run(adapter._on_nc_reconnected())
    assert adapter._health.snapshot()["healthy"] is True
    assert marks["connected"] == 1


def test_watchdog_tick_that_finds_the_client_connected_clears_unhealthy():
    mod, adapter = _watch_adapter()
    marks = _count_marks(adapter)
    adapter._nc = _Conn(connected=True)
    adapter._health.mark_unhealthy("not connected for 130s (nats-py reconnecting)")

    async def go():
        adapter._watchdog_tick()
        adapter._watchdog_tick()  # a second healthy tick changes nothing

    asyncio.run(go())
    assert adapter._health.snapshot()["healthy"] is True
    assert marks["connected"] == 1  # the recovery is reported once, not per tick


def test_rotation_rebuild_success_clears_unhealthy(monkeypatch):
    mod, adapter, marks, delays = _flaky_adapter(monkeypatch, up_after=10**9)
    _FlakyClient.state["up"] = True
    adapter._health.mark_unhealthy("rebuild failed (OSError)")
    asyncio.run(adapter._rotation_rebuild())
    assert adapter._jwt_rotations == 1
    assert adapter._health.snapshot()["healthy"] is True and marks["connected"] == 1


# ---------------------------------------------------------------------------
# 2. A dead client whose rotation rebuild keeps failing becomes unhealthy.
# ---------------------------------------------------------------------------


def _run_rotation_until_cancelled(adapter):
    async def go():
        try:
            await adapter._rotation_rebuild()
        except asyncio.CancelledError:
            pass

    asyncio.run(go())


def test_rotation_rebuild_failing_on_a_closed_client_marks_unhealthy_once(monkeypatch, caplog):
    """The watchdog leaves a rotation rebuild alone, so the rotator itself has to
    count its failures, or a CLOSED client could retry forever looking healthy."""
    mod, adapter, marks, delays = _flaky_adapter(monkeypatch, up_after=10**9, stop_after=8)
    adapter._nc = _Conn(connected=False, closed=True)
    with caplog.at_level("ERROR"):
        _run_rotation_until_cancelled(adapter)
    snap = adapter._health.snapshot()
    assert snap["healthy"] is False and snap["consecutive_failures"] == 8
    assert "OSError" in snap["reason"] and "hunter2" not in snap["reason"]
    assert marks["degraded"] == 1
    assert len([r for r in caplog.records if "UNHEALTHY" in r.getMessage()]) == 1


def test_rotation_rebuild_failing_while_the_old_client_still_works_is_not_an_outage(monkeypatch):
    """Control: the old connection still delivers, so a slow rotation is not
    unhealthy (the watchdog's connected tick would flap it back anyway)."""
    mod, adapter, marks, delays = _flaky_adapter(monkeypatch, up_after=10**9, stop_after=8)
    adapter._nc = _Conn(connected=True)
    _run_rotation_until_cancelled(adapter)
    assert len(delays) == 8  # it did fail and retry 8 times
    assert adapter._health.snapshot()["consecutive_failures"] == 0 and marks["degraded"] == 0


# ---------------------------------------------------------------------------
# 3. A CLOSED client's socket is closed when it is replaced.
# ---------------------------------------------------------------------------


class _Transport:
    def __init__(self, close_exc=None, wait_exc=None):
        self.closed = 0
        self.waited = 0
        self._close_exc = close_exc
        self._wait_exc = wait_exc

    def close(self):
        self.closed += 1
        if self._close_exc:
            raise self._close_exc

    async def wait_closed(self):
        self.waited += 1
        if self._wait_exc:
            raise self._wait_exc


class _ClosedClient:
    """nats-py's shape after close: CLOSED, ``close()`` a no-op (it
    returns early on an already-closed client), the transport still open."""

    is_closed = True
    is_connected = False

    def __init__(self, transport):
        self._transport = transport
        self.close_calls = 0

    async def close(self):
        self.close_calls += 1


def test_close_client_closes_the_transport_of_an_already_closed_client():
    sup = _sup()
    t = _Transport()
    asyncio.run(sup.close_client(_ClosedClient(t)))
    assert t.closed == 1 and t.waited == 1


def test_close_client_is_exception_safe():
    sup = _sup()

    class Boom:
        is_closed = False

        @property
        def _transport(self):
            raise RuntimeError("no transport")

        async def close(self):
            raise ConnectionResetError("Connection lost")

    async def go():
        await sup.close_client(None)
        await sup.close_client(Boom())
        await sup.close_client(_ClosedClient(_Transport(close_exc=OSError("bad fd"))))
        await sup.close_client(_ClosedClient(_Transport(wait_exc=ConnectionResetError("reset"))))

    asyncio.run(go())  # nothing raised


def test_failover_closes_the_dead_clients_socket(monkeypatch):
    """End to end: close leaves the real nats-py client CLOSED with its
    socket open. Once the adapter has rebuilt, that socket must be closed."""

    async def go():
        seen = []
        _quiet_unretrieved(asyncio.get_running_loop(), seen)
        server = await MiniNats().start()
        mod, adapter = _static_adapter(monkeypatch, server.url)
        assert await adapter.connect() is True
        first = adapter._nc
        writer = first._transport._io_writer
        await _congest_then_err(server, first)
        assert await _until(lambda: first.is_closed, 2.0)
        assert not writer.is_closing()  # the leak: nats-py died before closing it
        assert await _until(lambda: adapter._nc is not first and adapter._nc.is_connected, 5.0)
        closed = await _until(writer.is_closing, 2.0)
        await adapter.disconnect()
        await server.stop()
        return closed

    assert asyncio.run(go()), "the replaced CLOSED client's socket was left open (fd leak)"
