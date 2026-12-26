"""``dm_default: session``, context aware (the owner)."""

from __future__ import annotations

import asyncio

import pytest
from test_delivery import LIVE_KEY, SELF, FakeCtx, _adapter, _deliver

import reply_correlation as RC

PEER = "bot-mira"
OTHER = "cygnus"
SUBJ = f"agents.{PEER}.dm.{SELF}.reply"


class FakeStore:
    """The gateway's SessionStore: the live session key maps to session id sid-live."""

    def __init__(self, ids=None):
        self.ids = dict(ids or {LIVE_KEY: "sid-live"})

    def peek_session_id(self, key):
        return self.ids.get(key)


def _on(ctx=None, state_dir=None, **extra):
    cfg = {"dm_default": "session", **extra}
    if state_dir is not None:
        cfg["state_dir"] = state_dir
    mod, a, state = _adapter(cfg, ctx=ctx or FakeCtx())
    a._session_store = FakeStore()
    return mod, a, state


def _send_from(mod, a, session_id, args, tool="nats_send_tool"):
    async def main():
        a._loop = asyncio.get_running_loop()
        mod._set_active_adapter(a)
        try:
            fn = getattr(mod, tool)
            return await asyncio.get_running_loop().run_in_executor(None, lambda: fn(args, session_id=session_id))
        finally:
            mod._clear_active_adapter(a)

    return asyncio.run(main())


def _sent(a):
    return a._nc.published[-1][1]


def _live(ctx):
    return [i for i in ctx.injected if i["session_key"] == LIVE_KEY]


# ---------- the owner's three --------------------------------------------------------------------


def test_1_a_telegram_originated_send_then_the_peers_reply_lands_in_telegram():
    ctx = FakeCtx()
    mod, a, _ = _on(ctx)
    _send_from(mod, a, "sid-live", {"peer": PEER, "text": "can you check X?"})
    out = _sent(a)
    _deliver(a, mod, SUBJ, {"text": "X is fine", "id": "m-9", "msg_id": "m-9", "in_reply_to": out["msg_id"]})
    assert len(_live(ctx)) == 1 and "X is fine" in _live(ctx)[0]["content"]
    assert a.handled_events == []


def test_1b_a_late_ask_reply_lands_in_telegram():
    ctx = FakeCtx()
    mod, a, _ = _on(ctx)
    res = _send_from(mod, a, "sid-live", {"peer": PEER, "text": "status?", "timeout_s": 1}, tool="nats_ask_tool")
    assert "timeout" in res.lower() or "no reply" in res.lower(), res
    ask = _sent(a)
    late = {"text": "all green", "id": "m-10", "msg_id": "m-10", "in_reply_to": ask["msg_id"], "ask_id": ask["ask_id"]}
    _deliver(a, mod, SUBJ, late)
    assert len(_live(ctx)) == 1 and "all green" in _live(ctx)[0]["content"]


def test_1c_a_reply_that_only_keeps_the_context_lands_in_telegram():
    ctx = FakeCtx()
    mod, a, _ = _on(ctx)
    _send_from(mod, a, "sid-live", {"peer": PEER, "text": "thread start"})
    _deliver(a, mod, SUBJ, {"text": "continuing", "id": "m-11", "context_id": _sent(a)["context_id"]})
    assert len(_live(ctx)) == 1


def test_2_an_unsolicited_dm_lands_in_the_session_not_telegram():
    ctx = FakeCtx()
    mod, a, _ = _on(ctx)
    _deliver(a, mod, SUBJ, {"text": "fyi: deploy done", "id": "m-12"})
    assert ctx.injected == []
    assert len(a.handled_events) == 1 and a.handled_events[0].source.chat_id == PEER


def test_3_a_reply_citing_an_unknown_correlation_takes_the_session_path_with_one_notice():
    ctx = FakeCtx()
    mod, a, _ = _on(ctx)
    _deliver(a, mod, SUBJ, {"text": "SECRET-BODY answer", "id": "m-13", "in_reply_to": "msg-unknown"})
    assert len(a.handled_events) == 1  # the DM itself: session path
    notes = _live(ctx)
    assert len(notes) == 1
    assert PEER in notes[0]["content"] and "replied to an earlier request" in notes[0]["content"]
    assert "SECRET-BODY" not in notes[0]["content"]  # never the message text
    _deliver(a, mod, SUBJ, {"text": "second", "id": "m-14", "in_reply_to": "msg-unknown-2"})
    assert len(_live(ctx)) == 1  # rate-limited per peer


def test_3b_an_expired_correlation_takes_the_session_path():
    ctx = FakeCtx()
    mod, a, _ = _on(ctx)
    _send_from(mod, a, "sid-live", {"peer": PEER, "text": "old question"})
    sent = _sent(a)
    for key in list(a._correlations._entries):
        at, origin = a._correlations._entries[key]
        a._correlations._entries[key] = (at - RC.TTL_S - 1, origin)
    _deliver(a, mod, SUBJ, {"text": "late", "id": "m-15", "in_reply_to": sent["msg_id"]})
    assert len(a.handled_events) == 1
    assert all("late" not in i["content"] for i in ctx.injected)


def test_1d_a_live_nats_reply_then_the_peers_answer_lands_in_telegram():
    ctx = FakeCtx()
    mod, a, _ = _on(ctx)
    _send_from(
        mod,
        a,
        "sid-live",
        {"to": f"{PEER}/mac/main", "in_reply_to": "msg-peer-question-1", "text": "here you go"},
        tool="nats_reply_tool",
    )
    sent = _sent(a)
    _deliver(a, mod, SUBJ, {"text": "thanks, follow-up", "id": "msg-peer-0030", "in_reply_to": sent["msg_id"]})
    assert len(_live(ctx)) == 1 and "follow-up" in _live(ctx)[0]["content"]


def test_1e_a_late_reply_carrying_only_the_ask_id_lands_in_telegram():
    ctx = FakeCtx()
    mod, a, _ = _on(ctx)
    a._correlations.record(PEER, ask_id="ask-0123456789abcdef", origin="live", now=__import__("time").time())
    _deliver(a, mod, SUBJ, {"text": "late answer", "id": "msg-peer-0031", "ask_id": "ask-0123456789abcdef"})
    assert len(_live(ctx)) == 1 and "late answer" in _live(ctx)[0]["content"]


def test_1f_a_peers_clarifying_ask_on_a_live_thread_lands_in_telegram():
    ctx = FakeCtx()
    mod, a, _ = _on(ctx)
    _send_from(mod, a, "sid-live", {"peer": PEER, "text": "please check X"})
    ctxid = _sent(a)["context_id"]
    ask = {
        "text": "which X?",
        "id": "msg-peer-0032",
        "msg_id": "msg-peer-0032",
        "ask_id": "ask-peer-0032-x",
        "context_id": ctxid,
    }
    _deliver(a, mod, f"agents.{PEER}.dm.{SELF}.ask", ask)
    assert len(_live(ctx)) == 1 and "which X?" in _live(ctx)[0]["content"]


def test_a_late_reply_to_another_sessions_ask_takes_the_session_path_without_a_notice():
    ctx = FakeCtx()
    mod, a, _ = _on(ctx)
    res = _send_from(mod, a, "sid-peer-session", {"peer": PEER, "text": "q", "timeout_s": 1}, tool="nats_ask_tool")
    assert "timeout" in res.lower() or "no reply" in res.lower(), res
    ask = _sent(a)
    late = {"text": "late", "id": "msg-peer-0033", "in_reply_to": ask["msg_id"], "ask_id": ask["ask_id"]}
    _deliver(a, mod, SUBJ, late)
    assert ctx.injected == []  # no false "earlier request" notice
    assert len(a.handled_events) == 1


def test_the_file_tool_marks_a_live_send(monkeypatch):
    pytest.importorskip("file_transfer")
    mod, a, _ = _on(FakeCtx())
    seen = {}

    async def fake_send_file(peer, path, text="", topic="file", origin_live=False):
        seen["origin_live"] = origin_live
        return {"msg_id": "msg-x", "subject": "s", "file": {"name": "x", "size": 1, "sha256": "0" * 64}}

    monkeypatch.setattr(a, "send_file", fake_send_file)
    monkeypatch.setattr(
        mod._ft, "parse_send_file_args", lambda args, user: {"peer": PEER, "path": "/x", "text": "", "topic": "file"}
    )
    _send_from(mod, a, "sid-live", {"peer": PEER, "path": "/x"}, tool="nats_send_file_tool")
    assert seen["origin_live"] is True
    _send_from(mod, a, "sid-other", {"peer": PEER, "path": "/x"}, tool="nats_send_file_tool")
    assert seen["origin_live"] is False


def test_an_uncertain_publish_still_records_the_correlation():
    mod, a, _ = _on(FakeCtx())

    async def boom(*args, **kw):
        raise ConnectionError("wire dropped after send")

    a._nc.publish = boom
    try:
        asyncio.run(a.publish_dm(PEER, "maybe sent", origin_live=True, msg_id="msg-maybe-0001"))
    except Exception as exc:
        assert type(exc).__name__ == "_PublishUncertain"
    assert a._correlations.match(PEER, in_reply_to="msg-maybe-0001", now=__import__("time").time()) == "live"


# ---------- guards ---------------------------------------------------------------------------


def test_a_correlation_for_one_peer_never_routes_another_peer_live():
    ctx = FakeCtx()
    mod, a, _ = _on(ctx)
    _send_from(mod, a, "sid-live", {"peer": PEER, "text": "q"})
    cited = _sent(a)["msg_id"]
    _deliver(a, mod, f"agents.{OTHER}.dm.{SELF}.reply", {"text": "hijack", "id": "m-16", "in_reply_to": cited})
    assert all("hijack" not in i["content"] for i in ctx.injected)
    assert a.handled_events and a.handled_events[-1].source.chat_id == OTHER


def test_a_send_from_another_session_records_nothing():
    ctx = FakeCtx()
    mod, a, _ = _on(ctx)
    _send_from(mod, a, "sid-some-other-session", {"peer": PEER, "text": "from a peer session"})
    _deliver(a, mod, SUBJ, {"text": "answer", "id": "m-17", "in_reply_to": _sent(a)["msg_id"]})
    assert all("answer" not in i["content"] for i in ctx.injected)
    assert len(a.handled_events) == 1


def test_an_inbound_ask_is_unsolicited_not_a_reply():
    ctx = FakeCtx()
    mod, a, _ = _on(ctx)
    ask = {"text": "what is X?", "id": "msg-peer-0018", "msg_id": "msg-peer-0018", "ask_id": "ask-from-peer-1"}
    _deliver(a, mod, f"agents.{PEER}.dm.{SELF}.ask", ask)
    assert ctx.injected == []  # no notice: an ask is not a reply to us
    assert len(a.handled_events) == 1


def test_off_by_default_and_live_value_keep_todays_behaviour():
    for extra in (None, {"dm_default": "live"}):
        ctx = FakeCtx()
        mod, a, _ = _adapter(extra, ctx=ctx)
        a._session_store = FakeStore()
        _deliver(a, mod, SUBJ, {"text": "unsolicited", "id": "m-19"})
        assert len(_live(ctx)) == 1 and a.handled_events == []


def test_a_bad_dm_default_value_warns_and_stays_live():
    ctx = FakeCtx()
    mod, a, _ = _adapter({"dm_default": "telegram-off"}, ctx=ctx)
    assert a._dm_default == "live"
    assert any("dm_default" in w for w in a._dm_default_warnings)
    _deliver(a, mod, SUBJ, {"text": "unsolicited", "id": "m-20"})
    assert len(_live(ctx)) == 1


# ---------- restart persistence (leader) -----------------------------------------------------


def test_a_correlation_survives_a_gateway_restart():
    ctx = FakeCtx()
    mod, a, state = _on(ctx)
    _send_from(mod, a, "sid-live", {"peer": PEER, "text": "question before restart"})
    sent = _sent(a)
    ctx2 = FakeCtx()
    mod2, b, _ = _on(ctx2, state_dir=str(state))  # a new adapter on the same profile state dir
    _deliver(b, mod2, SUBJ, {"text": "answer after restart", "id": "m-21", "in_reply_to": sent["msg_id"]})
    assert len(_live(ctx2)) == 1 and "answer after restart" in _live(ctx2)[0]["content"]
