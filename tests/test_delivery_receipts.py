"""delivery receipts (docs/delivery-receipts.md).

A receipt is sent only when the sender asked (want_receipt: true) for an eligible
DM: `injected` when handed to a session or turn, `queued` when held (then
`injected` when the hold delivers it), `queued` for a digest. Never for a reply,
a task status, a NACK, a receipt or a ping. An inbound receipt is never
dispatched. At most 8 receipts per sender per 10 s.
"""

import asyncio
import json

from test_delivery import SELF, FakeMsg, _adapter
from test_live_hold_during_restore import RestoringCtx, _fast

PEER = "bot-zeta"
DM_SUBJECT = f"agents.{PEER}.dm.{SELF}.work"
RECEIPT_SUBJECT = f"agents.{SELF}.dm.{PEER}.receipt"


def _dm(mid="msg-zeta-0123456789abcdef", **extra):
    body = {
        "v": 1,
        "type": "dm",
        "from": PEER,
        "to": SELF,
        "text": f"please run {mid}",
        "msg_id": mid,
        "want_receipt": True,
    }
    body.update(extra)
    return body


async def _deliver_and_settle(adapter, mod, payload, subject=DM_SUBJECT):
    msg = FakeMsg(subject, payload)
    for route in adapter._routes:
        if mod._subject_matches(route.subject, subject):
            await adapter._on_route_message(route, msg)
    if adapter._hold_task is not None:
        await asyncio.wait_for(adapter._hold_task, timeout=5)
    for _ in range(100):  # done-callbacks drop finished tasks; yield so they run
        if not adapter._receipt_tasks:
            break
        await asyncio.gather(*list(adapter._receipt_tasks))
        await asyncio.sleep(0)
    assert not adapter._receipt_tasks


def _receipts(adapter):
    out = []
    for subject, body in adapter._nc.published:
        if subject == RECEIPT_SUBJECT:
            out.append(json.loads(body) if isinstance(body, (bytes, bytearray)) else body)
    return out


def test_live_delivery_sends_one_injected_receipt():
    mod, adapter, _ = _adapter()
    asyncio.run(_deliver_and_settle(adapter, mod, _dm()))
    (r,) = _receipts(adapter)
    assert (r["delivery"], r["in_reply_to"], r["to"], r["from"]) == (
        "injected",
        "msg-zeta-0123456789abcdef",
        PEER,
        SELF,
    )
    assert r["topic"] == "receipt" and "want_receipt" not in r and r["msg_id"] != r["in_reply_to"]


def test_session_mode_delivery_sends_injected():
    mod, adapter, _ = _adapter(extra={"routes": [{"subject": "agents.*.dm.{self}.>", "mode": "session"}]})
    asyncio.run(_deliver_and_settle(adapter, mod, _dm()))
    assert len(adapter.handled_events) == 1
    assert [r["delivery"] for r in _receipts(adapter)] == ["injected"]


def test_held_dm_gets_queued_then_injected():
    mod, adapter, _ = _adapter(ctx=RestoringCtx(refusals=2))
    _fast(adapter)
    asyncio.run(_deliver_and_settle(adapter, mod, _dm()))
    rs = _receipts(adapter)
    assert [r["delivery"] for r in rs] == ["queued", "injected"]
    assert rs[0]["delivery_reason"] and all(r["in_reply_to"] == "msg-zeta-0123456789abcdef" for r in rs)


def test_no_receipt_unless_asked_or_eligible():
    cases = (
        {"want_receipt": None},  # not asked
        {"want_receipt": "true"},  # not exactly True
        {"in_reply_to": "msg-zeta-aaaaaaaaaaaaaaaa"},  # a reply
        {"ask_id": "ask-1d2c3b4a59687706"},  # a task status / ask frame
        {"msg_id": None},  # nothing to name
    )
    for extra in cases:
        mod, adapter, _ = _adapter()
        payload = _dm(**extra)
        payload = {k: v for k, v in payload.items() if v is not None}
        asyncio.run(_deliver_and_settle(adapter, mod, payload))
        assert _receipts(adapter) == [], extra


def test_an_inbound_receipt_is_never_dispatched_or_answered():
    mod, adapter, ctx = _adapter()
    receipt = {
        "v": 1,
        "type": "dm",
        "from": PEER,
        "to": SELF,
        "text": "delivery: injected",
        "msg_id": "msg-zeta-bbbbbbbbbbbbbbbb",
        "in_reply_to": "msg-pr-cccccccccccccccc",
        "delivery": "injected",
        "want_receipt": True,
    }
    asyncio.run(_deliver_and_settle(adapter, mod, receipt, subject=f"agents.{PEER}.dm.{SELF}.receipt"))
    assert adapter.handled_events == [] and adapter._plugin_ctx.injected == []
    assert _receipts(adapter) == []
    assert adapter._counters.get("receipt_unbound") == 1


def test_receipts_are_rate_limited_per_sender():
    mod, adapter, _ = _adapter()

    async def burst():
        for i in range(12):
            await _deliver_and_settle(adapter, mod, _dm(mid=f"msg-zeta-{i:016d}"))

    asyncio.run(burst())
    assert len(_receipts(adapter)) == 8
    assert adapter._counters.get("receipt_rate_limited") == 4


class _PlainE2E:
    """e2e configured, but this peer is not `write`: the seal decision is plaintext."""

    stats = {"outbound_sealed": 0}

    def outbound_seal_decision(self, peer, seal_ready=False):
        return "send", "plaintext", None

    def outbound_headers(self, subject):
        return None


def test_a_sealed_dm_never_gets_a_plaintext_receipt():
    """"""
    mod, adapter, _ = _adapter()
    adapter._e2e = _PlainE2E()
    adapter._e2e_seal_ready = lambda peer: False
    asyncio.run(adapter._send_receipt(PEER, "msg-zeta-0123456789abcdef", "injected", sealed_in=True))
    assert _receipts(adapter) == []
    assert adapter._counters.get("receipt_downgrade_refused") == 1
    # the same plaintext decision for a plaintext DM still answers
    asyncio.run(adapter._send_receipt(PEER, "msg-zeta-0123456789abcdef", "injected", sealed_in=False))
    assert [r["delivery"] for r in _receipts(adapter)] == ["injected"]


# --- the injected receipt says whether a turn is running ---


def _tracker_for(mod, *, available=True, running_s=None):
    clock = [5000.0]
    tr = type(mod._TURN_TRACKER)(clock=lambda: clock[0], max_age_s=3600)
    tr.available = available
    if running_s is not None:
        tr.on_turn_start(session_id="s-main", turn_id="turn-1", parent_session_id="")
        clock[0] += running_s
    return tr


def test_injected_receipt_says_queued_behind_a_running_turn(monkeypatch):
    mod, adapter, _ = _adapter()
    monkeypatch.setattr(mod, "_TURN_TRACKER", _tracker_for(mod, running_s=1210))
    asyncio.run(_deliver_and_settle(adapter, mod, _dm()))
    (r,) = _receipts(adapter)
    assert r["delivery"] == "injected"  # wire state unchanged: old senders render it as before
    assert "a turn is running on this gateway (1210s)" in r["delivery_reason"]


def test_injected_receipt_says_idle_when_no_turn_runs(monkeypatch):
    mod, adapter, _ = _adapter()
    monkeypatch.setattr(mod, "_TURN_TRACKER", _tracker_for(mod))
    asyncio.run(_deliver_and_settle(adapter, mod, _dm()))
    (r,) = _receipts(adapter)
    assert (r["delivery"], r["delivery_reason"]) == ("injected", "session idle")


def test_injected_receipt_never_claims_idle_without_turn_hooks(monkeypatch):
    mod, adapter, _ = _adapter()
    monkeypatch.setattr(mod, "_TURN_TRACKER", _tracker_for(mod, available=False))
    asyncio.run(_deliver_and_settle(adapter, mod, _dm()))
    (r,) = _receipts(adapter)
    assert r["delivery_reason"] == "turn state unknown"


def test_held_then_injected_receipt_also_carries_turn_state(monkeypatch):
    mod, adapter, _ = _adapter(ctx=RestoringCtx(refusals=2))
    _fast(adapter)
    monkeypatch.setattr(mod, "_TURN_TRACKER", _tracker_for(mod, running_s=30))
    asyncio.run(_deliver_and_settle(adapter, mod, _dm()))
    rs = _receipts(adapter)
    assert [r["delivery"] for r in rs] == ["queued", "injected"]
    assert "(30s)" in rs[1]["delivery_reason"]


def test_register_wires_the_turn_hooks(monkeypatch):
    mod, _, _ = _adapter()
    # register() flips the shared module singleton; restore it so later tests in
    # this process do not see "session idle" instead of "unknown".
    monkeypatch.setattr(mod._TURN_TRACKER, "available", mod._TURN_TRACKER.available)
    hooks = []

    class Ctx:
        def register_hook(self, name, cb):
            hooks.append(name)

        def register_platform(self, **kw):
            pass

        def register_tool(self, *a, **kw):
            pass

    mod.register(Ctx())
    assert {"pre_llm_call", "post_llm_call", "on_session_end"} <= set(hooks)


SESSION_ROUTES = {"routes": [{"subject": "agents.*.dm.{self}.>", "mode": "session"}]}


def _session_adapter():
    """The test gateway stub's BasePlatformAdapter lacks the run-guard members real
    core has (gateway/platforms/base.py: _active_sessions, _source_session_key);
    install a minimal stand-in keyed like core (one key per peer and thread)."""
    mod, adapter, ctx = _adapter(extra=SESSION_ROUTES)
    adapter._active_sessions = {}
    adapter._source_session_key = lambda src: f"nats:dm:{src.chat_id}:{getattr(src, 'thread_id', None) or ''}"
    return mod, adapter, ctx


def _peer_key(adapter, thread_id=None):
    return adapter._source_session_key(adapter._session_source(PEER, dm=True, raw=_dm(), thread_id=thread_id))


def test_session_mode_receipt_reports_the_exact_peer_session_busy():
    mod, adapter, _ = _session_adapter()
    adapter._active_sessions[_peer_key(adapter)] = asyncio.Event()
    asyncio.run(_deliver_and_settle(adapter, mod, _dm()))
    (r,) = _receipts(adapter)
    assert r["delivery"] == "injected" and r["delivery_reason"].startswith("target session has a running turn")


def test_session_mode_receipt_ignores_a_busy_gateway_when_the_peer_session_is_idle(monkeypatch):
    mod, adapter, _ = _session_adapter()
    monkeypatch.setattr(mod, "_TURN_TRACKER", _tracker_for(mod, running_s=900))  # e.g. a Telegram turn
    adapter._active_sessions["nats:dm:someone-else:"] = asyncio.Event()  # another session busy
    asyncio.run(_deliver_and_settle(adapter, mod, _dm()))
    (r,) = _receipts(adapter)
    assert r["delivery_reason"] == "session idle"


def test_session_mode_state_is_read_before_dispatch_marks_the_session_active(monkeypatch):
    mod, adapter, _ = _session_adapter()
    real = adapter._dispatch_event

    async def dispatch_then_guard(chat_id, text, **kw):  # core sets the run guard on dispatch
        adapter._active_sessions[_peer_key(adapter, kw.get("thread_id"))] = asyncio.Event()
        return await real(chat_id, text, **kw)

    monkeypatch.setattr(adapter, "_dispatch_event", dispatch_then_guard)
    asyncio.run(_deliver_and_settle(adapter, mod, _dm()))
    (r,) = _receipts(adapter)
    assert r["delivery_reason"] == "session idle"


def test_session_mode_reason_is_unknown_on_a_core_without_run_guard_members():
    mod, adapter, _ = _adapter(extra=SESSION_ROUTES)  # the stub lacks them, like an older core
    asyncio.run(_deliver_and_settle(adapter, mod, _dm()))
    (r,) = _receipts(adapter)
    assert r["delivery_reason"] == "turn state unknown"


def test_adapter_loads_with_an_inert_tracker_when_turn_state_is_missing(tmp_path, monkeypatch):
    import importlib.util
    import shutil
    import sys
    from pathlib import Path

    # Block the module-name imports (a sibling on sys.path would satisfy them), so
    # the load reaches the file-path fallback and finds no turn_state.py there.
    monkeypatch.setitem(sys.modules, "turn_state", None)

    here = Path(__file__).resolve().parent
    src = next(p for p in (here / "adapter.py", here.parent / "adapter.py") if p.exists())
    shutil.copy(src, tmp_path / "adapter.py")  # no turn_state.py beside it
    spec = importlib.util.spec_from_file_location("adapter_without_turn_state", tmp_path / "adapter.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    assert m._TURN_TRACKER.describe() == "turn state unknown"
    assert m._register_turn_hooks(object()) is False
