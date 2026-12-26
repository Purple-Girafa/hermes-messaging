"""The reply context belongs to the turn that created it.

Core runs one turn per session at a time: a message that arrives while a turn is
running is queued behind it (BasePlatformAdapter._handle_message_while_active ->
_pending_messages, drained after on_processing_complete). Before the adapter
kept ONE reply context per peer and replaced it on every inbound DM, so a second
ask arriving mid-turn took over turn 1's context: turn 1's final (or a
promotion) carried ask 2's ids and ask 1 timed out.

Now the context is captured at dispatch and bound to that event, becomes the
active context when core calls on_processing_start(event), and is retired at
on_processing_complete(event). Sends during a turn (final, notices, working
statuses) and the promotion read the active turn's context.

The stub base adapter never calls the lifecycle hooks, so these tests drive them
the way core's _process_message_background does: on_processing_start(event),
the turn's sends, on_processing_complete(event, outcome).
"""

from __future__ import annotations

import asyncio
import enum
import json
import tempfile

from test_adapter_behavior import FakeKanbanBridge, FakeNatsClient, _load_adapter_module

import nats_ask as A

SELF = "lyra"
LABEL = "zeta"
PEER = "bot-zeta"
PEER_SESSION = f"{PEER}/zeta/messaging"
MY_SESSION = f"{SELF}/{LABEL}/main"
ASK1 = ("msg-zeta-" + "1" * 32, "ask-1111111111111111")
ASK2 = ("msg-zeta-" + "2" * 32, "ask-2222222222222222")


class Outcome(enum.Enum):
    SUCCESS = "success"
    FAILURE = "failure"


class RawMsg:
    def __init__(self, subject, payload):
        self.subject = subject
        self.data = json.dumps(payload).encode()
        self.reply = ""
        self.headers = None


def _adapter():
    mod, PlatformConfig = _load_adapter_module()
    a = mod.NatsAdapter(
        PlatformConfig(extra={"user": SELF, "host_label": LABEL, "state_dir": tempfile.mkdtemp(prefix="nats-turn-")})
    )
    a._user = SELF
    a._nc = FakeNatsClient()
    a._kanban_bridge = FakeKanbanBridge()
    return a


def _ask(a, ids, text):
    """A TS nats_ask_session arrives; returns the MessageEvent core would process."""
    msg_id, ask_id = ids
    frame = {
        "v": 1,
        "type": "dm",
        "ts": "2026-11-12T04:00:00Z",
        "from": PEER,
        "to": SELF,
        "text": text,
        "msg_id": msg_id,
        "ask_id": ask_id,
        "to_path": MY_SESSION,
        "from_path": PEER_SESSION,
    }
    n = len(a.handled_events)
    asyncio.run(a._on_message(RawMsg(f"agents.{PEER}.dm.{SELF}.session", frame)))
    assert len(a.handled_events) == n + 1
    return a.handled_events[-1]


def _start(a, ev):
    asyncio.run(a.on_processing_start(ev))


def _complete(a, ev, outcome=Outcome.SUCCESS):
    asyncio.run(a.on_processing_complete(ev, outcome))


def _bodies(a):
    return [b for _s, b in a._nc.published]


def _finals(a):
    return [b for b in _bodies(a) if b.get("ask_id") and "status" not in b]


class Asker:
    def __init__(self, *asks):
        self.loop = asyncio.new_event_loop()
        self.reg = A.AskRegistry()
        self.futs = {}
        for msg_id, ask_id in asks:
            fut = self.loop.create_future()
            self.reg.register(SELF, msg_id, ask_id, fut)
            self.futs[ask_id] = fut

    def feed_all(self, bodies):
        for b in bodies:
            self.reg.handle(SELF, b, verified=False, require_verified=False)

    def answer(self, ask_id):
        fut = self.futs[ask_id]
        return fut.result()["text"] if fut.done() else None


def test_second_ask_mid_turn_each_answer_carries_its_own_ids():
    a = _adapter()
    ev1 = _ask(a, ASK1, "first question")
    _start(a, ev1)
    ev2 = _ask(a, ASK2, "second question")  # arrives mid-turn, queued behind turn 1
    asyncio.run(a.send(PEER, "answer one"))  # turn 1's final
    _complete(a, ev1)
    _start(a, ev2)  # core drains the queued event
    asyncio.run(a.send(PEER, "answer two"))
    _complete(a, ev2)
    finals = _finals(a)
    assert [(f["text"], f["in_reply_to"], f["ask_id"]) for f in finals] == [
        ("answer one", *ASK1),
        ("answer two", *ASK2),
    ]
    asker = Asker(ASK1, ASK2)
    asker.feed_all(_bodies(a))
    assert (asker.answer(ASK1[1]), asker.answer(ASK2[1])) == ("answer one", "answer two")


def test_notice_mid_turn_is_a_working_status_for_the_turns_own_ask():
    a = _adapter()
    ev1 = _ask(a, ASK1, "first question")
    _start(a, ev1)
    _ask(a, ASK2, "second question")
    asyncio.run(a.send_or_update_status(PEER, "lifecycle", "⚠️ Rate limited, switching to fallback provider..."))
    notice = _bodies(a)[-1]
    assert (notice["status"], notice["in_reply_to"], notice["ask_id"]) == ("working", *ASK1)


def test_promotion_mid_turn_answers_the_turns_own_ask():
    a = _adapter()
    ev1 = _ask(a, ASK1, "first question")
    _start(a, ev1)
    asyncio.run(a.send(PEER, "answer one", metadata={"_interim_send": True}))  # commentary == final
    ev2 = _ask(a, ASK2, "second question")
    # core dedups turn 1's final against the commentary: no final send
    _complete(a, ev1)
    finals = _finals(a)
    assert [(f["text"], f["in_reply_to"], f["ask_id"]) for f in finals] == [("answer one", *ASK1)]
    _start(a, ev2)
    asyncio.run(a.send(PEER, "answer two", metadata={"_interim_send": True}))
    _complete(a, ev2)
    finals = _finals(a)
    assert [(f["text"], f["ask_id"]) for f in finals] == [("answer one", ASK1[1]), ("answer two", ASK2[1])]
    asker = Asker(ASK1, ASK2)
    asker.feed_all(_bodies(a))
    assert (asker.answer(ASK1[1]), asker.answer(ASK2[1])) == ("answer one", "answer two")


def test_turn_contexts_are_retired_and_bounded_per_peer():
    a = _adapter()
    ev = _ask(a, ASK1, "q")
    _start(a, ev)
    asyncio.run(a.send(PEER, "a"))
    _complete(a, ev)
    assert a._reply_ctx_by_turn == {} and a._turn_stack == {}
    # events core never processes (dropped, merged) cannot grow the table without bound
    for i in range(100):
        _ask(a, (f"msg-zeta-{i:032d}", f"ask-{i:016d}"), f"q{i}")
    assert len(a._reply_ctx_by_turn) <= a._TURN_CTX_PER_PEER


def test_without_lifecycle_hooks_the_latest_context_still_answers():
    # Outside a turn core started (or a core that never calls the hooks), the newest
    # context per peer is used, exactly as.
    a = _adapter()
    _ask(a, ASK1, "first question")
    _ask(a, ASK2, "second question")
    asyncio.run(a.send(PEER, "answer"))
    assert (_finals(a)[-1]["in_reply_to"], _finals(a)[-1]["ask_id"]) == ASK2


def test_merged_event_without_a_binding_falls_back_to_the_latest_context():
    import types

    a = _adapter()
    _ask(a, ASK1, "first question")
    _ask(a, ASK2, "second question")
    merged = types.SimpleNamespace(source=types.SimpleNamespace(chat_id=PEER, thread_id=None))
    _start(a, merged)
    asyncio.run(a.send(PEER, "answer to both"))
    _complete(a, merged)
    assert (_finals(a)[-1]["in_reply_to"], _finals(a)[-1]["ask_id"]) == ASK2


def test_an_unbound_turn_never_inherits_a_stale_active_binding():
    # Defence in depth: if a turn's completion hook never ran, the next turn (here an
    # unbound merged event) must not keep answering with the old turn's ask.
    import types

    a = _adapter()
    ev1 = _ask(a, ASK1, "first question")
    _start(a, ev1)
    _ask(a, ASK2, "second question")
    merged = types.SimpleNamespace(source=types.SimpleNamespace(chat_id=PEER, thread_id=None))
    _start(a, merged)
    asyncio.run(a.send(PEER, "answer"))
    assert (_finals(a)[-1]["in_reply_to"], _finals(a)[-1]["ask_id"]) == ASK2


# ---------- core's real order: queued DMs are drained IN-BAND, nested ---------------------------
#
# run_turn._run_agent_queued_followup: the outer turn's first response is delivered
# in-band, then on_processing_start(next) and a recursive _run_agent for it, then
# on_processing_complete(next); the chain's TERMINAL final is sent by the outer
# _process_message_background after the recursion unwinds, and only then does
# on_processing_complete(outer) fire. Core caps the recursion at depth 3.

ASK3 = ("msg-zeta-" + "3" * 32, "ask-3333333333333333")


def _final_pairs(a):
    return [(f["text"], f["ask_id"]) for f in _finals(a)]


def test_nested_followup_review_repro_each_final_answers_its_own_ask():
    a = _adapter()
    ev1 = _ask(a, ASK1, "first question")
    _start(a, ev1)
    ev2 = _ask(a, ASK2, "second question")  # queued behind turn 1
    asyncio.run(a.send(PEER, "answer one"))  # turn 1's first response, delivered in-band
    _start(a, ev2)  # nested
    asyncio.run(a.send(PEER, "Let me check.", metadata={"_interim_send": True}))
    ev3 = _ask(a, ASK3, "third question")  # arrives during the follow-up
    _complete(a, ev2)  # nested complete: nothing promoted, nothing retired
    assert _final_pairs(a) == [("answer one", ASK1[1])]
    asyncio.run(a.send(PEER, "answer two"))  # the terminal final, sent after unwinding
    _complete(a, ev1)  # outermost
    assert _final_pairs(a) == [("answer one", ASK1[1]), ("answer two", ASK2[1])]
    assert "Let me check." not in [f["text"] for f in _finals(a)]
    assert a._turn_stack == {}
    # ask 3 is its own later turn, untouched by the chain
    _start(a, ev3)
    asyncio.run(a.send(PEER, "answer three"))
    _complete(a, ev3)
    assert _final_pairs(a)[-1] == ("answer three", ASK3[1])
    asker = Asker(ASK1, ASK2, ASK3)
    asker.feed_all(_bodies(a))
    assert [asker.answer(x[1]) for x in (ASK1, ASK2, ASK3)] == ["answer one", "answer two", "answer three"]


def test_nested_followup_without_a_third_ask_still_sends_the_terminal_final():
    a = _adapter()
    ev1 = _ask(a, ASK1, "first question")
    _start(a, ev1)
    ev2 = _ask(a, ASK2, "second question")
    asyncio.run(a.send(PEER, "answer one"))
    _start(a, ev2)
    asyncio.run(a.send(PEER, "Let me check.", metadata={"_interim_send": True}))
    _complete(a, ev2)
    asyncio.run(a.send(PEER, "answer two"))
    _complete(a, ev1)
    assert _final_pairs(a) == [("answer one", ASK1[1]), ("answer two", ASK2[1])]


def test_nested_promotion_waits_for_the_outermost_complete():
    a = _adapter()
    ev1 = _ask(a, ASK1, "first question")
    _start(a, ev1)
    ev2 = _ask(a, ASK2, "second question")
    asyncio.run(a.send(PEER, "answer one"))
    _start(a, ev2)
    asyncio.run(a.send(PEER, "answer two", metadata={"_interim_send": True}))  # == the terminal final
    _complete(a, ev2)
    assert _final_pairs(a) == [("answer one", ASK1[1])]  # not promoted at the nested complete
    # core dedups the terminal final against the commentary: no final send
    _complete(a, ev1)
    assert _final_pairs(a) == [("answer one", ASK1[1]), ("answer two", ASK2[1])]
    n = len(a._nc.published)
    _complete(a, ev1)
    assert len(a._nc.published) == n  # at most once


def test_three_deep_chain_each_turn_answers_its_own_ask():
    a = _adapter()
    ev1 = _ask(a, ASK1, "q1")
    _start(a, ev1)
    ev2 = _ask(a, ASK2, "q2")
    ev3 = _ask(a, ASK3, "q3")
    asyncio.run(a.send(PEER, "answer one"))  # in-band
    _start(a, ev2)
    asyncio.run(a.send(PEER, "answer two"))  # in-band (ev3 still queued)
    _start(a, ev3)
    asyncio.run(a.send(PEER, "working on three", metadata={"_interim_send": True}))
    _complete(a, ev3)
    _complete(a, ev2)
    asyncio.run(a.send(PEER, "answer three"))  # the terminal final
    _complete(a, ev1)
    assert _final_pairs(a) == [("answer one", ASK1[1]), ("answer two", ASK2[1]), ("answer three", ASK3[1])]
    assert a._turn_stack == {} and a._reply_ctx_by_turn == {}


def test_three_deep_chain_with_a_deduped_middle_turn_promotes_it_at_the_end():
    a = _adapter()
    ev1 = _ask(a, ASK1, "q1")
    _start(a, ev1)
    ev2 = _ask(a, ASK2, "q2")
    ev3 = _ask(a, ASK3, "q3")
    asyncio.run(a.send(PEER, "answer one"))
    _start(a, ev2)
    # turn 2's in-band first response equals its commentary: core does not send it
    asyncio.run(a.send(PEER, "answer two", metadata={"_interim_send": True}))
    _start(a, ev3)
    _complete(a, ev3)
    _complete(a, ev2)
    asyncio.run(a.send(PEER, "answer three"))
    assert _final_pairs(a) == [("answer one", ASK1[1]), ("answer three", ASK3[1])]
    _complete(a, ev1)
    assert sorted(_final_pairs(a)) == sorted(
        [("answer one", ASK1[1]), ("answer three", ASK3[1]), ("answer two", ASK2[1])]
    )


def test_a_failed_nested_turn_is_not_promoted():
    a = _adapter()
    ev1 = _ask(a, ASK1, "q1")
    _start(a, ev1)
    ev2 = _ask(a, ASK2, "q2")
    asyncio.run(a.send(PEER, "answer one"))
    _start(a, ev2)
    asyncio.run(a.send(PEER, "Let me check.", metadata={"_interim_send": True}))
    _complete(a, ev2, Outcome.FAILURE)
    _complete(a, ev1)
    assert _final_pairs(a) == [("answer one", ASK1[1])]
