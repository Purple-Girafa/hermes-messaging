"""core's clarify prompt is bridged over NATS.

The adapter overrides core's ``send_clarify`` hook: the question goes to the session's
peer as a NATS ask (topic ``ask``, fresh msg_id + ask_id), on the same publish path as
nats_ask, so it is redacted and sealed like a reply. A reply from THAT peer (the
ACL-authentic subject sender, never the body ``from``) bound to the question by
``in_reply_to`` = its msg_id (or its ask_id) is passed to core's
``resolve_gateway_clarify`` and is not delivered as a DM. Any other reply, or one that
arrives after the clarify ended, is an ordinary DM. Peer events still carry
allow_gateway_control=False and approval prompts are still withheld.

``FakeClarify`` mirrors the adapter-facing API of core's tools/clarify_gateway.py
(register / get_pending / resolve_gateway_clarify / SKIPPED), whose semantics are:
get_pending returns the entry only while unanswered; resolve returns False once it
is answered, timed out or cleared.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

from test_delivery import _adapter
from test_nats_ask import Nc

PEER = "bot-zeta"
OTHER = "lyra"
CID = "c1a2b3c4d5"
SESSION = "agent:main:nats:dm:bot-zeta"


class FakeClarify:
    SKIPPED = "\x00skipped"
    CANCELLED = "\x00cancelled"

    def __init__(self):
        self.entries = {}
        self.resolved = {}

    def register(self, clarify_id, session_key, question, choices, multi_select=False):
        entry = SimpleNamespace(
            clarify_id=clarify_id,
            session_key=session_key,
            question=question,
            choices=list(choices) if choices else None,
            multi_select=bool(multi_select) and bool(choices),
            done=False,
        )
        self.entries[clarify_id] = entry
        return entry

    def get_pending(self, clarify_id):
        entry = self.entries.get(clarify_id)
        return entry if entry is not None and not entry.done else None

    def resolve_gateway_clarify(self, clarify_id, response):
        entry = self.entries.get(clarify_id)
        if entry is None or entry.done:
            return False
        entry.done = True
        self.resolved[clarify_id] = response
        return True

    def expire(self, clarify_id):
        self.entries[clarify_id].done = True


def _session_adapter(fake):
    mod, a, _state = _adapter(extra={"routes": [{"subject": "agents.*.dm.{self}.>", "mode": "session"}]})
    a._nc = Nc()
    a._loop = None
    mod._clarify_api = lambda: fake
    return mod, a


async def _inbound(mod, a, peer, payload):
    from test_adapter_behavior import FakeMsg

    msg = FakeMsg(f"agents.{peer}.dm.{a._user}.reply", payload)
    for route in a._routes:
        if mod._subject_matches(route.subject, msg.subject):
            await a._on_route_message(route, msg)


def _ask(a, fake, question="Which env?", choices=None, multi=False, cid=CID):
    fake.register(cid, SESSION, question, choices, multi)
    return asyncio.run(a.send_clarify(PEER, question, choices, cid, SESSION))


def _texts(a):
    return [e.text for e in a.handled_events]


# --- outbound -------------------------------------------------------------------------
def test_clarify_goes_to_the_session_peer_as_an_ask():
    fake = FakeClarify()
    _mod, a = _session_adapter(fake)
    res = _ask(a, fake, "Deploy where?", ["staging (Recommended)", "prod"])
    assert res.success
    subject, body, _h = a._nc.published[-1]
    assert subject == f"agents.{a._user}.dm.{PEER}.ask"
    assert body["msg_id"] and body["ask_id"] and body["msg_id"] != body["ask_id"]
    assert "Deploy where?" in body["text"] and "1. staging (Recommended)" in body["text"] and "2. prod" in body["text"]
    assert "in_reply_to" not in body and "status" not in body  # a question, not an answer
    assert res.raw_response == {"msg_id": body["msg_id"], "ask_id": body["ask_id"]}


# --- inbound: the bound peer answers ----------------------------------------------------
def test_bound_peer_reply_resolves_the_clarify_and_is_not_a_dm():
    fake = FakeClarify()
    mod, a = _session_adapter(fake)
    _ask(a, fake)
    q = a._nc.published[-1][1]
    asyncio.run(_inbound(mod, a, PEER, {"text": "staging please", "from": PEER, "in_reply_to": q["msg_id"]}))
    assert fake.resolved == {CID: "staging please"}
    assert a.handled_events == [] and a._plugin_ctx.injected == []
    assert a._clarify_relays == {}


def test_bound_reply_by_ask_id_with_a_choice_number_picks_the_label():
    fake = FakeClarify()
    mod, a = _session_adapter(fake)
    _ask(a, fake, choices=["staging (Recommended)", "prod"])
    q = a._nc.published[-1][1]
    asyncio.run(_inbound(mod, a, PEER, {"text": "2", "ask_id": q["ask_id"], "status": "done"}))
    assert fake.resolved == {CID: "prod"}


def test_multi_select_reply_becomes_a_json_array_of_labels():
    fake = FakeClarify()
    mod, a = _session_adapter(fake)
    _ask(a, fake, choices=["a", "b", "c"], multi=True)
    q = a._nc.published[-1][1]
    asyncio.run(_inbound(mod, a, PEER, {"text": "1, c", "in_reply_to": q["msg_id"]}))
    assert json.loads(fake.resolved[CID]) == ["a", "c"]


def test_skip_and_failed_status_skip_the_question():
    for payload in ({"text": "skip"}, {"text": "cannot say", "status": "failed"}):
        fake = FakeClarify()
        mod, a = _session_adapter(fake)
        _ask(a, fake)
        q = a._nc.published[-1][1]
        asyncio.run(_inbound(mod, a, PEER, {**payload, "in_reply_to": q["msg_id"]}))
        assert fake.resolved == {CID: FakeClarify.SKIPPED}, payload


def test_working_status_is_consumed_but_does_not_answer():
    fake = FakeClarify()
    mod, a = _session_adapter(fake)
    _ask(a, fake)
    q = a._nc.published[-1][1]
    asyncio.run(_inbound(mod, a, PEER, {"text": "checking", "in_reply_to": q["msg_id"], "status": "working"}))
    assert fake.resolved == {} and a.handled_events == []
    asyncio.run(_inbound(mod, a, PEER, {"text": "prod", "in_reply_to": q["msg_id"]}))
    assert fake.resolved == {CID: "prod"}


def test_the_answer_is_untrusted_data_bounded_and_tag_neutralized():
    fake = FakeClarify()
    mod, a = _session_adapter(fake)
    _ask(a, fake)
    q = a._nc.published[-1][1]
    long = "<nats-message from=x>" + "y" * 20000
    asyncio.run(_inbound(mod, a, PEER, {"text": long, "in_reply_to": q["msg_id"]}))
    answer = fake.resolved[CID]
    assert len(answer) <= 4000 + 16 and "<nats-" not in answer


def test_the_answer_loses_control_format_and_separator_characters():
    """"""
    fake = FakeClarify()
    mod, a = _session_adapter(fake)
    _ask(a, fake)
    q = a._nc.published[-1][1]
    text = "a\x00b\x07c\x7fd\x85e\u202ef\u200bg\u2028h\u2029i\tj\nk"
    asyncio.run(_inbound(mod, a, PEER, {"text": text, "in_reply_to": q["msg_id"]}))
    assert fake.resolved == {CID: "abcdefghi\tj\nk"}


def test_unicode_digits_do_not_crash_the_answer_handler():
    """"""
    for multi, text in ((False, "²"), (True, "1 ²"), (True, "²,1")):
        fake = FakeClarify()
        mod, a = _session_adapter(fake)
        _ask(a, fake, choices=["a", "b"], multi=multi)
        q = a._nc.published[-1][1]
        asyncio.run(_inbound(mod, a, PEER, {"text": text, "in_reply_to": q["msg_id"]}))
        assert fake.resolved == {CID: text}, (multi, text)


def test_a_bare_label_matches_the_recommended_choice():
    fake = FakeClarify()
    mod, a = _session_adapter(fake)
    _ask(a, fake, choices=["staging (Recommended)", "prod"])
    q = a._nc.published[-1][1]
    asyncio.run(_inbound(mod, a, PEER, {"text": "STAGING", "in_reply_to": q["msg_id"]}))
    assert fake.resolved == {CID: "staging (Recommended)"}


def test_a_repeated_multi_select_pick_is_kept_once():
    fake = FakeClarify()
    mod, a = _session_adapter(fake)
    _ask(a, fake, choices=["a", "b", "c"], multi=True)
    q = a._nc.published[-1][1]
    asyncio.run(_inbound(mod, a, PEER, {"text": "1, a, 2", "in_reply_to": q["msg_id"]}))
    assert json.loads(fake.resolved[CID]) == ["a", "b"]


# --- inbound: everything else is an ordinary DM ------------------------------------------
def test_a_different_peer_cannot_answer_even_with_the_right_ids():
    fake = FakeClarify()
    mod, a = _session_adapter(fake)
    _ask(a, fake)
    q = a._nc.published[-1][1]
    # Body `from` claims the session peer; the ACL-authentic subject says OTHER.
    asyncio.run(
        _inbound(mod, a, OTHER, {"text": "prod", "from": PEER, "in_reply_to": q["msg_id"], "ask_id": q["ask_id"]})
    )
    assert fake.resolved == {}
    assert len(a.handled_events) == 1 and a.handled_events[0].source.chat_id == OTHER
    assert len(a._clarify_relays) == 1  # still waiting for the real peer


def test_an_unbound_reply_from_the_peer_is_a_normal_dm():
    fake = FakeClarify()
    mod, a = _session_adapter(fake)
    _ask(a, fake)
    asyncio.run(_inbound(mod, a, PEER, {"text": "unrelated news", "from": PEER}))
    asyncio.run(_inbound(mod, a, PEER, {"text": "other thread", "in_reply_to": "msg-not-the-clarify-0001"}))
    assert fake.resolved == {}
    assert _texts(a) and any("unrelated news" in t for t in _texts(a))
    assert any("other thread" in t for t in _texts(a))


def test_a_stale_reply_after_the_clarify_ended_is_a_normal_dm():
    fake = FakeClarify()
    mod, a = _session_adapter(fake)
    _ask(a, fake)
    q = a._nc.published[-1][1]
    fake.expire(CID)  # timed out / cleared in core
    # Even a progress status for the ended clarify is not swallowed.
    asyncio.run(_inbound(mod, a, PEER, {"text": "still looking", "in_reply_to": q["msg_id"], "status": "working"}))
    assert any("still looking" in t for t in _texts(a))
    assert a._clarify_relays == {}
    asyncio.run(_inbound(mod, a, PEER, {"text": "too late: prod", "in_reply_to": q["msg_id"]}))
    assert fake.resolved == {}
    assert any("too late: prod" in t for t in _texts(a))


def test_a_retired_clarify_no_longer_binds_replies():
    fake = FakeClarify()
    mod, a = _session_adapter(fake)
    _ask(a, fake)
    q = a._nc.published[-1][1]
    asyncio.run(a.retire_clarify_card(CID, "expired"))
    assert a._clarify_relays == {}
    asyncio.run(_inbound(mod, a, PEER, {"text": "prod", "in_reply_to": q["msg_id"]}))
    assert fake.resolved == {} and len(a.handled_events) == 1


def test_a_second_answer_to_the_same_clarify_is_a_normal_dm():
    fake = FakeClarify()
    mod, a = _session_adapter(fake)
    _ask(a, fake)
    q = a._nc.published[-1][1]
    asyncio.run(_inbound(mod, a, PEER, {"text": "prod", "in_reply_to": q["msg_id"]}))
    asyncio.run(_inbound(mod, a, PEER, {"text": "actually staging", "in_reply_to": q["msg_id"]}))
    assert fake.resolved == {CID: "prod"}
    assert any("actually staging" in t for t in _texts(a))


# --- approvals stay closed ---------------------------------------------------------------
def test_approvals_are_still_refused_while_clarify_is_relayed():
    fake = FakeClarify()
    mod, a = _session_adapter(fake)
    _ask(a, fake)
    q = a._nc.published[-1][1]
    # An unbound "/approve" is a normal peer event that cannot control the gateway.
    asyncio.run(_inbound(mod, a, PEER, {"text": "/approve always", "from": PEER}))
    assert len(a.handled_events) == 1
    event = a.handled_events[0]
    assert event.allow_gateway_control is False and not event.is_command()
    # A bound "/approve" only ever becomes the clarify's answer text, nothing else.
    asyncio.run(_inbound(mod, a, PEER, {"text": "/approve always", "in_reply_to": q["msg_id"]}))
    assert fake.resolved == {CID: "/approve always"}
    # The approval prompt itself is still never delivered to a peer.
    n = len(a._nc.published)
    res = asyncio.run(
        a.send(PEER, "Dangerous command: rm -rf /tmp/x\nReply /approve", metadata={"is_approval_prompt": True})
    )
    assert res.success
    body = a._nc.published[n][1]
    assert "rm -rf" not in json.dumps(body) and "operator" in body["text"]
    assert len(a._nc.published) == n + 1
    # The adapter still renders no approval buttons.
    own = vars(mod.NatsAdapter)
    assert "_send_exec_approval_prompt" not in own and "send_exec_approval" not in own


def test_peer_note_no_longer_says_clarify_is_unanswerable_but_keeps_approval():
    fake = FakeClarify()
    mod, _a = _session_adapter(fake)
    note = mod._PEER_SESSION_NOTE
    assert "cannot answer" not in note and "clarify" in note
    assert "cannot approve" in note


def test_a_clarify_that_is_no_longer_pending_is_a_quiet_no_op():
    """"""
    fake = FakeClarify()
    _mod, a = _session_adapter(fake)
    res = asyncio.run(a.send_clarify(PEER, "gone?", None, "c-never-registered", SESSION))
    assert res.success and a._nc.published == [] and a._clarify_relays == {}


def test_an_unexpected_error_is_a_decline_not_a_plain_failure():
    fake = FakeClarify()
    _mod, a = _session_adapter(fake)
    fake.register(CID, SESSION, "q", None)

    def boom(*_a, **_k):
        raise KeyError("ctx")

    a._reply_ctx_for = boom
    res = asyncio.run(a.send_clarify(PEER, "q", None, CID, SESSION))
    assert not res.success and res.raw_response["code"] == "egress_declined"
    assert a._nc.published == [] and a._clarify_relays == {}


class _FailingNc(Nc):
    async def publish(self, subject, data, headers=None):
        self.published.append((subject, json.loads(data.decode()), headers))
        raise ConnectionError("socket closed mid-write")


def test_a_publish_error_after_the_frame_may_be_out_is_ambiguous_and_keeps_the_relay():
    """"""
    fake = FakeClarify()
    mod, a = _session_adapter(fake)
    a._nc = _FailingNc()
    res = _ask(a, fake)
    assert not res.success and res.raw_response.get("ambiguous") is True
    assert res.raw_response.get("code") != "egress_declined"
    q = a._nc.published[-1][1]
    assert len(a._clarify_relays) == 1
    a._nc = Nc()
    asyncio.run(_inbound(mod, a, PEER, {"text": "prod", "in_reply_to": q["msg_id"]}))
    assert fake.resolved == {CID: "prod"}


def test_a_full_relay_table_declines_new_questions_and_never_evicts_a_waiting_one():
    """"""
    fake = FakeClarify()
    mod, a = _session_adapter(fake)
    qs = []
    for i in range(16):
        assert _ask(a, fake, cid=f"c{i:09d}").success
        qs.append(a._nc.published[-1][1])
    n = len(a._nc.published)
    res = _ask(a, fake, cid="c-seventeen")
    assert not res.success and res.raw_response["code"] == "egress_declined"
    assert len(a._nc.published) == n and len(a._clarify_relays) == 16
    asyncio.run(_inbound(mod, a, PEER, {"text": "prod", "in_reply_to": qs[0]["msg_id"]}))
    assert fake.resolved == {"c000000000": "prod"}


def test_relays_of_ended_clarifies_are_pruned_before_the_cap_applies():
    fake = FakeClarify()
    _mod, a = _session_adapter(fake)
    for i in range(16):
        _ask(a, fake, cid=f"c{i:09d}")
        fake.expire(f"c{i:09d}")
    assert _ask(a, fake, cid="c-new").success
    assert [r["clarify_id"] for r in a._clarify_relays.values()] == ["c-new"]


class _FastReplyNc(Nc):
    """Delivers the peer's answer while the question's publish is still in flight."""

    def __init__(self, mod, a):
        super().__init__()
        self.mod, self.a = mod, a

    async def publish(self, subject, data, headers=None):
        body = json.loads(data.decode())
        self.published.append((subject, body, headers))
        if subject.endswith(".ask"):
            await _inbound(self.mod, self.a, PEER, {"text": "fast", "in_reply_to": body["msg_id"]})


def test_the_relay_is_bound_before_the_question_is_published():
    fake = FakeClarify()
    mod, a = _session_adapter(fake)
    a._nc = _FastReplyNc(mod, a)
    assert _ask(a, fake).success
    assert fake.resolved == {CID: "fast"} and a.handled_events == []


def test_a_reply_naming_two_different_relays_answers_neither():
    """"""
    fake = FakeClarify()
    mod, a = _session_adapter(fake)
    _ask(a, fake, cid="c-one")
    q1 = a._nc.published[-1][1]
    _ask(a, fake, cid="c-two")
    q2 = a._nc.published[-1][1]
    asyncio.run(_inbound(mod, a, PEER, {"text": "x", "in_reply_to": q1["msg_id"], "ask_id": q2["ask_id"]}))
    assert fake.resolved == {} and len(a.handled_events) == 1


PEER_SESSION = f"{PEER}/hostp/sess-1"


def _session_question(fake):
    mod, a = _session_adapter(fake)
    a._host_label = "h"
    a._session_reply_ctx[(PEER, "")] = {"context_id": "ctx-1", "to_path": PEER_SESSION}
    assert _ask(a, fake).success
    q = a._nc.published[-1][1]
    assert q["to_path"] == PEER_SESSION
    return mod, a, q


def _nack(mod, a, failed_msg_id, sender=PEER):
    return mod._sm.build_nack(
        self_user=sender,
        to_path=f"{a._user}/h/main",
        failed_msg_id=failed_msg_id,
        error="unknown_session",
        msg_id="msg-" + "a" * 32,
        ts="2026-11-17T00:00:00+00:00",
    )


def test_a_nacked_question_is_asked_again_at_the_host_address():
    """The session the question was addressed to is gone: the peer's plugin NACKs it.
    The NACK is not a turn; the question goes once more without to_path, and the
    answer to that one resolves the clarify."""
    fake = FakeClarify()
    mod, a, q = _session_question(fake)
    asyncio.run(_inbound(mod, a, PEER, _nack(mod, a, q["msg_id"])))
    assert a.handled_events == [] and fake.resolved == {}
    q2 = a._nc.published[-1][1]
    assert q2["msg_id"] != q["msg_id"] and "to_path" not in q2 and q2["text"] == q["text"]
    assert [r["msg_id"] for r in a._clarify_relays.values()] == [q2["msg_id"]]
    asyncio.run(_inbound(mod, a, PEER, {"text": "prod", "in_reply_to": q2["msg_id"]}))
    assert fake.resolved == {CID: "prod"}


def test_after_a_nacked_question_the_turn_reply_does_not_go_to_the_dead_session():
    """"""
    fake = FakeClarify()
    mod, a, q = _session_question(fake)
    asyncio.run(_inbound(mod, a, PEER, _nack(mod, a, q["msg_id"])))
    q2 = a._nc.published[-1][1]
    asyncio.run(_inbound(mod, a, PEER, {"text": "prod", "in_reply_to": q2["msg_id"]}))
    assert fake.resolved == {CID: "prod"}
    n = len(a._nc.published)
    assert asyncio.run(a.send(PEER, "final answer of the turn")).success
    final = a._nc.published[n][1]
    assert final["text"] == "final answer of the turn" and "to_path" not in final


def test_a_nacked_question_that_cannot_be_asked_again_releases_the_waiter():
    fake = FakeClarify()
    mod, a, q = _session_question(fake)
    a._nc.is_connected = False  # the re-ask is refused before the wire
    asyncio.run(_inbound(mod, a, PEER, _nack(mod, a, q["msg_id"])))
    assert fake.resolved == {CID: FakeClarify.CANCELLED}
    assert a.handled_events == [] and a._clarify_relays == {}


def test_a_nack_from_another_peer_does_not_touch_the_clarify():
    fake = FakeClarify()
    mod, a, q = _session_question(fake)
    n = len(a._nc.published)
    asyncio.run(_inbound(mod, a, OTHER, _nack(mod, a, q["msg_id"], sender=OTHER)))
    assert fake.resolved == {} and len(a._nc.published) == n
    assert [r["msg_id"] for r in a._clarify_relays.values()] == [q["msg_id"]]
