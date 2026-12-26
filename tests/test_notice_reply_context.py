"""Gateway notices never consume a peer's ask.

The turn reply answers a pending ask by carrying its in_reply_to + ask_id. Hermes
core also sends gateway notices through the adapter during a turn: the one-time
"No home channel ... /sethome" platform notice, lifecycle statuses such as
"Billing or credits exhausted, switching to fallback provider", and interim
sends marked `_interim_send`. Seen live after step 6: the notice was the first
send of the turn, took the reply context, and resolved the TS ask before the
model's real answer.

Notices reach the adapter on distinct paths (hermes-agent gateway):
  * `_deliver_platform_notice` -> `send_private_notice` when the platform's
    `notice_delivery` is "private" (the NATS adapter defaults it so);
  * the status callback -> `send_or_update_status` when the adapter has it;
  * mid-turn sends carry `metadata["_interim_send"] = True` ("NOT the turn-final").
They go out as a `working` status for the open ask (the asker keeps waiting), or
plain when no ask is open, and never consume the context. The final reply does.

The oracle for "resolves" is nats_ask.AskRegistry, the Python twin of the TS
asker's rule: a working status is recorded, a final reply resolves.
"""

from __future__ import annotations

import asyncio
import enum
import json
import tempfile
import types

from test_adapter_behavior import FakeKanbanBridge, FakeNatsClient, _load_adapter_module

import nats_ask as A

SELF = "lyra"
LABEL = "zeta"
PEER = "bot-zeta"
PEER_SESSION = f"{PEER}/zeta/messaging"
MY_SESSION = f"{SELF}/{LABEL}/main"
ASK_MSG = "msg-zeta-6f1c2a9b4d3e5f706f1c2a9b4d3e5f70"
ASK_ID = "ask-1d2c3b4a59687706"
SETHOME = (
    "📬 No home channel is set for Nats. A home channel is where Hermes delivers cron job results and "
    "cross-platform messages.\n\nType /sethome to make this chat your home channel, or ignore to skip."
)
BILLING = "⚠️ Billing or credits exhausted — switching to fallback provider..."


class RawMsg:
    def __init__(self, subject, payload):
        self.subject = subject
        self.data = json.dumps(payload).encode()
        self.reply = ""
        self.headers = None


def _adapter(extra=None):
    mod, PlatformConfig = _load_adapter_module()
    cfg = {"user": SELF, "host_label": LABEL, "state_dir": tempfile.mkdtemp(prefix="nats-notice-")}
    cfg.update(extra or {})
    a = mod.NatsAdapter(PlatformConfig(extra=cfg))
    a._user = SELF
    a._nc = FakeNatsClient()
    a._kanban_bridge = FakeKanbanBridge()
    return mod, a


def _ts_session_ask():
    """The exact frame a TS nats_ask_session sends (no topic field)."""
    return {
        "v": 1,
        "type": "dm",
        "ts": "2026-11-12T04:00:00Z",
        "from": PEER,
        "to": SELF,
        "text": "please confirm receipt",
        "msg_id": ASK_MSG,
        "ask_id": ASK_ID,
        "to_path": MY_SESSION,
        "from_path": PEER_SESSION,
    }


def _ask_in(a):
    asyncio.run(a._on_message(RawMsg(f"agents.{PEER}.dm.{SELF}.session", _ts_session_ask())))
    assert len(a.handled_events) == 1


class Asker:
    """The peer's side: one pending ask, judged by nats_ask.AskRegistry."""

    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self.fut = self.loop.create_future()
        self.reg = A.AskRegistry()
        self.entry = self.reg.register(SELF, ASK_MSG, ASK_ID, self.fut)

    def feed(self, body) -> bool:
        return self.reg.handle(SELF, body, verified=False, require_verified=False)

    @property
    def resolved(self) -> bool:
        return self.fut.done()


def _published(a):
    return [b for _s, b in a._nc.published]


# ---------- the live bugs ------------------------------------------------------------------


def test_sethome_notice_then_reply_only_the_reply_resolves():
    _, a = _adapter()
    _ask_in(a)
    asker = Asker()
    # core's first-contact notice, on the platform-notice path
    res = asyncio.run(a.send_private_notice(PEER, PEER, SETHOME, metadata=None))
    assert res.success
    for body in _published(a):
        asker.feed(body)
    assert not asker.resolved
    asyncio.run(a.send(PEER, "Receipt confirmed."))
    final = _published(a)[-1]
    assert (final["in_reply_to"], final["ask_id"]) == (ASK_MSG, ASK_ID)
    assert "status" not in final and final["to_path"] == PEER_SESSION
    assert asker.feed(final) and asker.resolved
    assert asker.fut.result()["text"] == "Receipt confirmed."


def test_billing_fallback_notice_is_a_working_status_and_the_error_reply_resolves():
    _, a = _adapter()
    _ask_in(a)
    asker = Asker()
    asyncio.run(a.send_or_update_status(PEER, "lifecycle", BILLING, metadata=None))
    notice = _published(a)[-1]
    assert notice["text"] == BILLING
    assert (notice["status"], notice["in_reply_to"], notice["ask_id"]) == ("working", ASK_MSG, ASK_ID)
    assert notice["to_path"] == PEER_SESSION and notice["from_path"] == MY_SESSION
    assert asker.feed(notice) and not asker.resolved
    assert asker.entry.latest_status()["status"] == "working"
    # the turn ends with the error as its final reply: that one answers
    asyncio.run(a.send(PEER, "Billing or credits exhausted: provider returned 402"))
    final = _published(a)[-1]
    assert (final["in_reply_to"], final["ask_id"]) == (ASK_MSG, ASK_ID) and "status" not in final
    assert asker.feed(final) and asker.resolved


# ---------- the three notice paths -------------------------------------------------------------


def test_interim_send_is_a_working_status():
    _, a = _adapter()
    _ask_in(a)
    asyncio.run(a.send(PEER, "Checking the pipeline first.", metadata={"_interim_send": True}))
    notice = _published(a)[-1]
    assert (notice["status"], notice["ask_id"]) == ("working", ASK_ID)
    assert "_interim_send" not in notice
    asyncio.run(a.send(PEER, "Green."))
    final = _published(a)[-1]
    assert (final["in_reply_to"], final["ask_id"]) == (ASK_MSG, ASK_ID) and "status" not in final


def test_private_notice_other_than_sethome_is_a_working_status():
    _, a = _adapter()
    _ask_in(a)
    asyncio.run(a.send_private_notice(PEER, PEER, "⚠️ Credits are running low (90% used).", metadata=None))
    notice = _published(a)[-1]
    assert (notice["status"], notice["in_reply_to"]) == ("working", ASK_MSG)


def test_notice_without_an_open_ask_carries_no_ask_fields():
    _, a = _adapter()
    asyncio.run(a.send_or_update_status(PEER, "lifecycle", BILLING, metadata=None))
    notice = _published(a)[-1]
    assert not {"in_reply_to", "ask_id", "status"} & set(notice)


def test_several_notices_never_close_the_ask():
    _, a = _adapter()
    _ask_in(a)
    asker = Asker()
    for text in (BILLING, "⚠️ Rate limited — switching to fallback provider...", "still working"):
        asyncio.run(a.send_or_update_status(PEER, "lifecycle", text, metadata=None))
        assert asker.feed(_published(a)[-1])
    assert not asker.resolved
    asyncio.run(a.send(PEER, "done"))
    assert asker.feed(_published(a)[-1]) and asker.resolved


# ---------- /sethome and the loop breaker ---------------------------------------------------------


def test_sethome_notice_is_suppressed_on_nats():
    _, a = _adapter()
    res = asyncio.run(a.send_private_notice(PEER, PEER, SETHOME, metadata=None))
    assert res.success  # success, so the gateway does not fall back to a public send
    assert a._nc.published == []
    assert a._counters.get("notice_sethome_suppressed") == 1


def test_a_model_reply_mentioning_sethome_is_still_sent():
    _, a = _adapter()
    asyncio.run(a.send(PEER, "run /sethome on your side if you want cron results there"))
    assert len(a._nc.published) == 1


def test_notice_during_a_suppressed_turn_is_dropped_and_keeps_the_suppression():
    _, a = _adapter()
    a._suppress_reply_for_chat[PEER] = True  # loop breaker armed (auto-notice turn)
    asyncio.run(a.send_or_update_status(PEER, "lifecycle", BILLING, metadata=None))
    assert a._nc.published == []
    assert a._suppress_reply_for_chat.get(PEER) is True
    asyncio.run(a.send(PEER, "reply to an auto-notice"))
    assert a._nc.published == []


# ---------- notice_delivery default ---------------------------------------------------------------


def test_notice_delivery_defaults_to_private_without_touching_the_shared_config():
    mod, PlatformConfig = _load_adapter_module()
    cfg = PlatformConfig(extra={"user": SELF, "state_dir": tempfile.mkdtemp()})
    a = mod.NatsAdapter(cfg)
    assert a.config.extra["notice_delivery"] == "private"
    assert "notice_delivery" not in cfg.extra  # the gateway's own config object is not mutated
    b = mod.NatsAdapter(PlatformConfig(extra={"user": SELF, "notice_delivery": "public"}))
    assert b.config.extra["notice_delivery"] == "public"


# ---------- core's commentary dedup: the answer went out only as interim ------------------------
#
# interim_assistant_messages is on by default: commentary goes out through the stream
# consumer marked `_interim_send`, and at turn end core skips the final send when the
# final text equals commentary it already delivered (run_turn
# _run_agent_mark_streamed_delivery -> has_durably_delivered_text). Stop gates, the codex
# runtime and truncation continuations all hit it. Core then calls
# on_processing_complete(event, outcome) after delivery.


class Outcome(enum.Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    CANCELLED = "cancelled"


def _event():
    return types.SimpleNamespace(source=types.SimpleNamespace(chat_id=PEER, thread_id=None), message_id="m1")


def _complete(a, outcome=Outcome.SUCCESS):
    asyncio.run(a.on_processing_complete(_event(), outcome))


def test_deduped_final_is_promoted_from_the_last_interim_exactly_once():
    _, a = _adapter()
    _ask_in(a)
    asker = Asker()
    asyncio.run(a.send(PEER, "Let me check.", metadata={"_interim_send": True}))
    asyncio.run(a.send(PEER, "Receipt confirmed.", metadata={"_interim_send": True}))  # == the final
    # core: final text equals delivered commentary, so no final send happens
    for body in _published(a):
        asker.feed(body)
    assert not asker.resolved
    _complete(a)
    final = _published(a)[-1]
    assert final["text"] == "Receipt confirmed."
    assert (final["in_reply_to"], final["ask_id"]) == (ASK_MSG, ASK_ID) and "status" not in final
    assert final["to_path"] == PEER_SESSION
    assert asker.feed(final) and asker.resolved
    n = len(a._nc.published)
    _complete(a)  # at most once per turn
    _complete(a)
    assert len(a._nc.published) == n
    finals = [b for b in _published(a) if b.get("ask_id") == ASK_ID and "status" not in b]
    assert len(finals) == 1


def test_a_platform_notice_is_never_promoted():
    _, a = _adapter()
    _ask_in(a)
    asyncio.run(a.send_or_update_status(PEER, "lifecycle", BILLING, metadata=None))
    asyncio.run(a.send_private_notice(PEER, PEER, "⚠️ Credits are running low (90% used).", metadata=None))
    asyncio.run(a.send_private_notice(PEER, PEER, SETHOME, metadata=None))
    n = len(a._nc.published)
    _complete(a)
    assert len(a._nc.published) == n
    assert all(b.get("status") == "working" for b in _published(a))


def test_a_platform_notice_after_the_commentary_does_not_replace_it():
    _, a = _adapter()
    _ask_in(a)
    asyncio.run(a.send(PEER, "Receipt confirmed.", metadata={"_interim_send": True}))
    asyncio.run(a.send_or_update_status(PEER, "lifecycle", BILLING, metadata=None))
    _complete(a)
    assert _published(a)[-1]["text"] == "Receipt confirmed."
    assert "status" not in _published(a)[-1]


def test_no_promotion_when_the_real_final_was_sent():
    _, a = _adapter()
    _ask_in(a)
    asyncio.run(a.send(PEER, "Let me check.", metadata={"_interim_send": True}))
    asyncio.run(a.send(PEER, "Here is the full answer."))
    n = len(a._nc.published)
    _complete(a)
    assert len(a._nc.published) == n


def test_no_promotion_on_a_failed_or_cancelled_turn_and_none_later():
    for outcome in (Outcome.FAILURE, Outcome.CANCELLED):
        _, a = _adapter()
        _ask_in(a)
        asyncio.run(a.send(PEER, "Let me check.", metadata={"_interim_send": True}))
        n = len(a._nc.published)
        _complete(a, outcome)
        _complete(a)  # the turn is over: its interim does not leak into a later completion
        assert len(a._nc.published) == n


def test_interim_for_an_earlier_ask_is_not_promoted_for_a_new_one():
    _, a = _adapter()
    _ask_in(a)
    asyncio.run(a.send(PEER, "Let me check.", metadata={"_interim_send": True}))
    # a new ask from the same peer replaces the reply context before the turn completes
    second = {**_ts_session_ask(), "msg_id": "msg-zeta-" + "b" * 32, "ask_id": "ask-2d2c3b4a59687706", "text": "q2"}
    asyncio.run(a._on_message(RawMsg(f"agents.{PEER}.dm.{SELF}.session", second)))
    n = len(a._nc.published)
    _complete(a)
    assert len(a._nc.published) == n


def test_no_promotion_when_nats_reply_already_answered_the_ask():
    _, a = _adapter()
    _ask_in(a)
    asyncio.run(a.send(PEER, "Let me check.", metadata={"_interim_send": True}))
    # the model answered with the nats_reply tool (it marks the ask answered)
    asyncio.run(
        a.publish_dm(PEER, "answered", topic="session", in_reply_to=ASK_MSG, ask_id=ASK_ID, to_path=PEER_SESSION)
    )
    n = len(a._nc.published)
    _complete(a)
    assert len(a._nc.published) == n
    # decided before any send (send() would also refuse a duplicate final, silently)
    assert "interim_promoted_to_final" not in a._counters


def test_candidate_is_bound_to_the_ask_it_was_sent_for():
    # Defence in depth: today a new inbound replaces the whole reply context, but a
    # candidate must never answer an ask other than the one it went out for.
    _, a = _adapter()
    _ask_in(a)
    asyncio.run(a.send(PEER, "Let me check.", metadata={"_interim_send": True}))
    ctx = a._session_reply_ctx[(PEER, "")]
    ctx.update(ask_id="ask-2d2c3b4a59687706", ask_msg_id="msg-zeta-" + "b" * 32)
    n = len(a._nc.published)
    _complete(a)
    assert len(a._nc.published) == n


def test_a_withheld_approval_prompt_is_a_working_status_never_the_answer():
    """"""
    _, a = _adapter()
    _ask_in(a)
    asker = Asker()
    asyncio.run(a.send(PEER, "Receipt confirmed.", metadata={"_interim_send": True}))
    prompt = "⚠️ approve `cat secrets` ? Reply /approve or /deny."
    asyncio.run(a.send(PEER, prompt, metadata={"is_approval_prompt": True, "_interim_send": True}))
    notice = _published(a)[-1]
    assert notice["status"] == "working" and "operator" in notice["text"]
    assert "/approve" not in notice["text"]
    for body in _published(a):
        asker.feed(body)
    assert not asker.resolved
    _complete(a)
    final = _published(a)[-1]
    assert final["text"] == "Receipt confirmed." and "status" not in final
    assert asker.feed(final) and asker.fut.result()["text"] == "Receipt confirmed."
