"""A live DM refused during the gateway's startup restore
must be HELD and retried live, not downgraded to the paired session path.

The gateway does not signal "restoring" distinctly (inject_message returns a bare False for
every refusal), so the adapter infers it: a plain False, soon after adapter start, from a host
that confirms allow_gateway_injection. FakeCtx below models exactly that surface.
"""

import asyncio
import logging
import time

from test_delivery import SELF, FakeMsg, _adapter

DM_SUBJECT = f"agents.bot-zeta.dm.{SELF}.comms"


class RestoringCtx:
    """refuses (bare False) `refusals` times, then accepts. allowed models allow_gateway_injection."""

    def __init__(self, refusals=2, allowed=True, raises=False):
        self.refusals = refusals
        self.allowed = allowed
        self.raises = raises
        self.calls = 0
        self.injected = []

    def _gateway_injection_allowed(self):
        return self.allowed

    def inject_message(self, content, role="user", *, session_key=None, origin=None):
        self.calls += 1
        if self.raises:
            raise RuntimeError("boom")
        if self.calls <= self.refusals:
            return False
        self.injected.append({"content": content, "session_key": session_key})
        return True


def _fast(adapter, **kw):
    adapter._hold_backoff_first_s = 0.01
    adapter._hold_backoff_max_s = 0.02
    for k, v in kw.items():
        setattr(adapter, k, v)


def _dm(adapter, mod, mid="nats-h1"):
    route = next(r for r in adapter._routes if mod._subject_matches(r.subject, DM_SUBJECT))
    return adapter._on_route_message(
        route, FakeMsg(DM_SUBJECT, {"text": f"ping {mid}", "id": mid, "context_id": "bot-zeta"})
    )


def _run(coro):
    return asyncio.run(coro)


async def _deliver_and_settle(adapter, mod, n=1):
    for i in range(n):
        await _dm(adapter, mod, mid=f"nats-h{i}")
    if adapter._hold_task is not None:
        await asyncio.wait_for(adapter._hold_task, timeout=5)


def test_refusal_during_restore_then_ready_delivers_live_without_session_dispatch():
    ctx = RestoringCtx(refusals=2)
    mod, adapter, _ = _adapter(ctx=ctx)
    _fast(adapter)
    noted = []
    adapter._note_inbound = lambda text: noted.append(text) or True

    _run(_deliver_and_settle(adapter, mod))

    assert len(noted) == 1, "a held DM delivered live must be noted like any live delivery"
    assert len(ctx.injected) == 1, "held DM never delivered live"
    assert adapter.handled_events == [], "DM leaked to the paired session path (pairing prompt)"
    assert adapter._counters.get("live_held") == 1
    assert adapter._held == []


def test_held_dm_is_not_dispatched_before_the_gateway_is_ready():
    """The handler returns while the DM is held: nothing on the session path yet."""
    ctx = RestoringCtx(refusals=10**6)
    mod, adapter, _ = _adapter(ctx=ctx)
    _fast(adapter, _hold_backoff_first_s=5, _hold_backoff_max_s=5)

    async def scenario():
        await _dm(adapter, mod)
        assert len(adapter._held) == 1
        assert adapter.handled_events == []
        adapter._hold_task.cancel()

    _run(scenario())


def test_permanent_refusal_falls_back_immediately():
    """allow_gateway_injection off is permanent: no hold, session fallback at once."""
    ctx = RestoringCtx(refusals=10**6, allowed=False)
    mod, adapter, _ = _adapter(ctx=ctx)
    _fast(adapter)

    _run(_deliver_and_settle(adapter, mod))

    assert adapter._held == [] and adapter._hold_task is None
    assert len(adapter.handled_events) == 1
    assert ctx.calls == 1, "retried a permanent refusal"
    assert adapter._counters.get("live_held", 0) == 0


def test_raised_injection_error_is_permanent():
    ctx = RestoringCtx(raises=True)
    mod, adapter, _ = _adapter(ctx=ctx)
    _run(_deliver_and_settle(adapter, mod))
    assert len(adapter.handled_events) == 1 and adapter._held == []


def test_refusal_outside_startup_window_is_not_held():
    """A mid-run refusal (session gone) must not stall a DM for 60 s."""
    ctx = RestoringCtx(refusals=10**6)
    mod, adapter, _ = _adapter(ctx=ctx)
    adapter._started_mono = time.monotonic() - adapter._hold_startup_window_s - 1

    _run(_deliver_and_settle(adapter, mod))

    assert adapter._held == [] and len(adapter.handled_events) == 1


def test_timeout_falls_back_to_session_and_logs_it(caplog):
    ctx = RestoringCtx(refusals=10**6)
    mod, adapter, _ = _adapter(ctx=ctx)
    _fast(adapter, _hold_max_age_s=0.1)

    with caplog.at_level(logging.WARNING, logger=""):
        _run(_deliver_and_settle(adapter, mod))

    assert len(adapter.handled_events) == 1
    assert adapter._counters.get("live_hold_timeout") == 1
    assert any("hold timeout" in r.getMessage() for r in caplog.records)
    assert ctx.injected == []


def _texts(adapter):
    return [e.text for e in adapter.handled_events]


def test_queue_is_bounded_and_overflow_sends_the_OLDEST_to_session():
    ctx = RestoringCtx(refusals=10**6)
    mod, adapter, _ = _adapter(ctx=ctx)
    _fast(adapter, _hold_max_count=3, _hold_backoff_first_s=5, _hold_backoff_max_s=5)

    async def scenario():
        for i in range(5):
            await _dm(adapter, mod, mid=f"nats-b{i}")
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        held = [h["message_id"] for h in adapter._held]
        handled = _texts(adapter)
        adapter._hold_task.cancel()
        return held, handled

    held, handled = _run(scenario())
    assert len(held) == 3, "queue exceeded its cap"
    assert held == ["nats-b2", "nats-b3", "nats-b4"], "newest DMs must keep their place in line"
    assert len(handled) == 2 and "nats-b0" in handled[0] and "nats-b1" in handled[1], (
        "overflow must send the OLDEST to session, in order"
    )


def test_disconnect_flushes_held_dms_to_session_never_drops(caplog):
    ctx = RestoringCtx(refusals=10**6)
    mod, adapter, _ = _adapter(ctx=ctx)
    _fast(adapter, _hold_backoff_first_s=5, _hold_backoff_max_s=5)

    async def scenario():
        await _dm(adapter, mod, mid="nats-d0")
        await _dm(adapter, mod, mid="nats-d1")
        assert len(adapter._held) == 2 and adapter.handled_events == []
        await adapter.disconnect()

    with caplog.at_level(logging.WARNING):
        _run(scenario())

    assert len(adapter.handled_events) == 2, "held DMs were dropped on disconnect"
    assert "nats-d0" in _texts(adapter)[0] and "nats-d1" in _texts(adapter)[1]
    assert adapter._held == []
    assert any("2 held live DM" in r.getMessage() for r in caplog.records), "flush count not logged"


def test_drain_error_on_one_item_falls_it_back_and_the_loop_continues(caplog):
    ctx = RestoringCtx(refusals=1)
    mod, adapter, _ = _adapter(ctx=ctx)
    _fast(adapter)
    calls = {"n": 0}

    def flaky(text, route, count=True):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("notify boom")

    adapter._note_live_delivered = flaky

    async def scenario():
        await _dm(adapter, mod, mid="nats-e0")
        await _dm(adapter, mod, mid="nats-e1")
        await asyncio.wait_for(adapter._hold_task, timeout=5)

    with caplog.at_level(logging.WARNING):
        _run(scenario())

    assert adapter._held == [], "DMs stranded after a drain error"
    assert len(adapter.handled_events) == 1 and "nats-e0" in _texts(adapter)[0], "failed item must go to session"
    assert len(ctx.injected) == 2, "later item must still be delivered live"
    assert any("drain error" in r.getMessage() for r in caplog.records)


def test_window_starts_at_connect_not_at_construction(monkeypatch):
    mod, adapter, _ = _adapter()

    def _no_creds(config, *_args):  # connect() bails out right after the window is set: no network
        raise ValueError("no creds in test")

    monkeypatch.setattr(mod, "_get_creds", _no_creds)
    adapter._started_mono = time.monotonic() - 10_000
    old = adapter._started_mono
    try:
        _run(adapter.connect())
    except Exception:
        pass
    assert adapter._started_mono > old, "connect() must restart the hold window"
    adapter._started_mono = old
    try:
        _run(adapter.connect(is_reconnect=True))
    except Exception:
        pass
    assert adapter._started_mono == old, "a reconnect must not reopen the window"


def test_default_caps_are_60s_and_small():
    mod, adapter, _ = _adapter()
    assert adapter._hold_max_age_s == 60.0
    assert 0 < adapter._hold_max_count <= 32


def test_held_messages_keep_arrival_order():
    ctx = RestoringCtx(refusals=1)
    mod, adapter, _ = _adapter(ctx=ctx)
    _fast(adapter)

    _run(_deliver_and_settle(adapter, mod, n=3))

    assert len(ctx.injected) == 3 and adapter.handled_events == []
    bodies = [c["content"] for c in ctx.injected]
    assert [("nats-h%d" % i) in b for i, b in enumerate(bodies)] == [True] * 3


def test_refusal_that_turns_permanent_while_held_falls_back_at_once(caplog):
    """Held on a transient refusal, then the host reports injection off: no waiting out 60 s."""
    ctx = RestoringCtx(refusals=10**6)
    mod, adapter, _ = _adapter(ctx=ctx)
    _fast(adapter)
    real = ctx.inject_message

    def flip(*a, **k):
        ctx.allowed = False
        return real(*a, **k)

    async def scenario():
        await _dm(adapter, mod)
        assert len(adapter._held) == 1
        ctx.inject_message = flip
        await asyncio.wait_for(adapter._hold_task, timeout=5)

    with caplog.at_level(logging.WARNING):
        _run(scenario())

    assert len(adapter.handled_events) == 1 and adapter._held == []
    assert any("permanent refusal" in r.getMessage() for r in caplog.records)


def test_cancel_during_a_fallback_await_still_dispatches_exactly_once():
    """disconnect() cancels the drain task; a DM whose session fallback is mid-await (already
    off the queue) must still be dispatched, once: no loss, no duplicate."""
    ctx = RestoringCtx(refusals=10**6)
    mod, adapter, _ = _adapter(ctx=ctx)
    _fast(adapter, _hold_max_age_s=0.05)
    started, release, dispatched = asyncio.Event(), asyncio.Event(), []

    async def slow_fallback(why):
        started.set()
        await release.wait()
        dispatched.append(why)

    async def scenario():
        adapter._held.append(
            {
                "text": "t",
                "route": None,
                "subject": "s",
                "message_id": "nats-c0",
                "fallback": slow_fallback,
                "deadline": time.monotonic() + 0.05,
            }
        )
        adapter._hold_task = asyncio.ensure_future(adapter._drain_held())
        await asyncio.wait_for(started.wait(), timeout=5)
        adapter._hold_task.cancel()
        await asyncio.sleep(0)
        release.set()
        await adapter.disconnect()

    _run(scenario())

    assert len(dispatched) == 1, f"expected exactly one dispatch, got {len(dispatched)}"
    assert adapter._held == []
