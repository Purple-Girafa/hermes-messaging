"""tell the owner when live delivery FAILS."""

import asyncio

from test_delivery import SELF, _adapter
from test_live_hold_during_restore import RestoringCtx, _deliver_and_settle, _dm, _fast

NOTICE = f"agents.{SELF}.dm.bridge.delivery-held"


def _notices(adapter):
    return [p for s, p in adapter._nc.published if s == NOTICE]


async def _settle(adapter):
    if adapter._hold_task is not None:
        await asyncio.wait_for(adapter._hold_task, timeout=5)
    while adapter._receipt_tasks or adapter._hold_evict_tasks:
        await asyncio.gather(*list(adapter._receipt_tasks), *list(adapter._hold_evict_tasks))


def _send(adapter, mod, mid):
    async def go():
        await _dm(adapter, mod, mid=mid)
        await _settle(adapter)

    asyncio.run(go())


def _gone(adapter):
    adapter._live_session_known = lambda: False


def test_startup_hold_that_delivers_sends_no_notice():
    mod, adapter, _ = _adapter(ctx=RestoringCtx(refusals=2))
    _fast(adapter)
    asyncio.run(_deliver_and_settle(adapter, mod, 1))
    asyncio.run(_settle(adapter))
    assert adapter._counters.get("live_held", 0) >= 1
    assert _notices(adapter) == []


def test_live_session_gone_sends_one_notice_with_reason_and_count_only():
    mod, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
    _gone(adapter)
    _send(adapter, mod, "nats-g1")
    (notice,) = _notices(adapter)
    assert notice["reason"] == "no_live_session" and notice["count"] == 1
    assert notice["from"] == SELF and notice["to"] == "bridge" and notice["type"] == "dm"
    assert set(notice) == {"v", "type", "ts", "from", "to", "text", "reason", "count"}
    assert "nats-g1" not in repr(notice), "no peer text or message id"
    assert adapter._counters.get("held_notice_sent") == 1


def test_hold_timeout_sends_hold_timeout():
    mod, adapter, _ = _adapter(ctx=RestoringCtx(refusals=10_000))
    _fast(adapter, _hold_max_age_s=0.05)
    _send(adapter, mod, "nats-t1")
    reasons = [n["reason"] for n in _notices(adapter)]
    assert reasons == ["hold_timeout"]


def test_failures_inside_the_window_accumulate_into_the_next_notice():
    mod, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
    _gone(adapter)
    for i in range(3):
        _send(adapter, mod, f"nats-w{i}")
    assert [n["count"] for n in _notices(adapter)] == [1]
    adapter._held_notice_last -= adapter._held_notice_interval_s + 1
    _send(adapter, mod, "nats-w9")
    assert [n["count"] for n in _notices(adapter)] == [1, 3], "2 throttled + this one"


def test_disconnected_keeps_the_count_and_does_not_burn_the_window():
    mod, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
    _gone(adapter)
    adapter._nc.is_connected = False
    _send(adapter, mod, "nats-d1")
    assert _notices(adapter) == [] and adapter._held_notice_last is None
    adapter._nc.is_connected = True
    _send(adapter, mod, "nats-d2")
    assert [n["count"] for n in _notices(adapter)] == [2]


def test_a_live_event_that_is_not_a_dm_sends_no_notice():
    mod, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
    _gone(adapter)

    async def go():  # inside a running loop, or no notice task could ever be scheduled
        assert adapter._inject_live("event text", None, subject="agents.x.broadcast.y") is False
        await _settle(adapter)

    asyncio.run(go())
    assert _notices(adapter) == []
    assert adapter._held_notice_pending == 0, "a non-DM is not counted either"


def test_a_held_dm_then_refused_for_good_in_the_drain_notifies():
    mod, adapter, _ = _adapter(ctx=RestoringCtx(refusals=10_000))
    _fast(adapter)

    async def go():
        await _dm(adapter, mod, mid="nats-p1")
        assert adapter._held, "the DM must be held first (transient refusal)"
        _gone(adapter)  # the drain's next attempt is now a permanent refusal
        await _settle(adapter)

    asyncio.run(go())
    assert [n["reason"] for n in _notices(adapter)] == ["no_live_session"]
