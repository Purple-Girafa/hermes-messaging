"""an ask_id answers only the ask it came with.

The plugin now records every inbound ask (peer, msg_id) -> (ask_id, from_path) and
nats_reply refuses an ask_id bound to a DIFFERENT message, or an answer addressed to a
session other than the one that asked. An ask_id it has never seen (e.g. after a
restart) still passes, as before.
"""

import pytest
from test_session_addressing import PEER, SELF, _adapter, _deliver, _frame, _with_loop

ASKER = f"{PEER}/zeta/nats-revamp"
OTHER = f"{PEER}/zeta/voice-mode"
ASK_MSG = "msg-zeta-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
ASK_ID = "ask-" + "zeta-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
OTHER_MSG = "msg-zeta-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"


def _two_sessions(monkeypatch):
    mod, a = _adapter()
    mod._set_active_adapter(a)
    # The asking session's question, on topic `ask`.
    _deliver(
        a,
        _frame(from_path=ASKER, msg_id=ASK_MSG, ask_id=ASK_ID, text="please collect the evidence"),
        subject=f"agents.{PEER}.dm.{SELF}.ask",
    )
    # A different session of the same peer, a plain session message (no ask).
    _deliver(a, _frame(from_path=OTHER, msg_id=OTHER_MSG, to_path=None, text="is the blob done?"))
    a._nc.published.clear()
    return mod, a


def _reply(mod, a, **args):
    loop = _with_loop(a)
    try:
        return mod.nats_reply_tool({"text": "an answer", **args})
    finally:
        loop.call_soon_threadsafe(loop.stop)


def _sent(a):
    return [b for _s, b in a._nc.published if isinstance(b, dict)]


def test_the_incident_another_sessions_message_cannot_carry_this_ask_id(monkeypatch):
    mod, a = _two_sessions(monkeypatch)
    out = _reply(mod, a, to=OTHER, in_reply_to=OTHER_MSG, ask_id=ASK_ID, status="done")
    assert out.startswith("Error:"), out
    assert ASK_MSG in out, "the refusal must name the message the ask_id belongs to"
    assert _sent(a) == [], "a misbound answer must not reach the wire"


def test_an_ask_is_answered_only_to_the_session_that_asked(monkeypatch):
    mod, a = _two_sessions(monkeypatch)
    out = _reply(mod, a, to=OTHER, in_reply_to=ASK_MSG, ask_id=ASK_ID, status="done")
    assert out.startswith("Error:") and ASKER in out, out
    assert _sent(a) == []


def test_a_wrong_ask_id_for_the_ask_is_refused(monkeypatch):
    mod, a = _two_sessions(monkeypatch)
    out = _reply(mod, a, to=ASKER, in_reply_to=ASK_MSG, ask_id="ask-" + "zeta-cccccccccccccccccccccccccccccccc")
    assert out.startswith("Error:") and ASK_ID in out, out
    assert _sent(a) == []


def test_the_right_answer_still_goes_out(monkeypatch):
    mod, a = _two_sessions(monkeypatch)
    out = _reply(mod, a, to=ASKER, in_reply_to=ASK_MSG, ask_id=ASK_ID, status="done")
    assert out.startswith("Sent status done"), out
    (body,) = _sent(a)
    assert (body["to_path"], body["in_reply_to"], body["ask_id"]) == (ASKER, ASK_MSG, ASK_ID)


def test_a_plain_reply_to_the_other_session_still_goes_out(monkeypatch):
    mod, a = _two_sessions(monkeypatch)
    out = _reply(mod, a, to=OTHER, in_reply_to=OTHER_MSG)
    assert out.startswith("Sent reply"), out
    (body,) = _sent(a)
    assert "ask_id" not in body and body["to_path"] == OTHER


@pytest.mark.parametrize("target", [{"to": ASKER}, {"to_peer": PEER}])
def test_an_ask_id_never_seen_passes_as_before(monkeypatch, target):
    """After a restart the record is gone: no false refusal of a legitimate late answer."""
    mod, a = _adapter()
    mod._set_active_adapter(a)
    out = _reply(mod, a, in_reply_to=ASK_MSG, ask_id=ASK_ID, status="done", **target)
    assert out.startswith("Sent status done"), out


def test_the_ask_record_is_bounded(monkeypatch):
    mod, a = _adapter()
    for i in range(a._INBOUND_ASKS_MAX + 50):
        a._note_inbound_ask(PEER, f"msg-zeta-{i:032d}", f"ask-zeta-{i:032d}", ASKER)
    assert len(a._inbound_asks) == a._INBOUND_ASKS_MAX
    assert len(a._inbound_ask_by_id) == a._INBOUND_ASKS_MAX


def test_evicting_an_old_ask_keeps_a_newer_ask_with_the_same_id(monkeypatch):
    """"""
    mod, a = _adapter()
    a._note_inbound_ask(PEER, "msg-zeta-" + "1" * 32, ASK_ID, ASKER)
    a._note_inbound_ask(PEER, "msg-zeta-" + "2" * 32, ASK_ID, ASKER)
    for i in range(a._INBOUND_ASKS_MAX - 1):  # evicts exactly the first ask
        a._note_inbound_ask("someone-else", f"msg-x-{i:032d}", f"ask-x-{i:032d}", "")
    assert (PEER, "msg-zeta-" + "1" * 32) not in a._inbound_asks
    assert a._inbound_ask_by_id[(PEER, ASK_ID)] == "msg-zeta-" + "2" * 32


def test_a_session_topic_ask_is_recorded_and_guarded(monkeypatch):
    """A TS nats_ask_session arrives on topic `session` with a to_path."""
    from test_session_addressing import MY_SESSION

    mod, a = _adapter()
    mod._set_active_adapter(a)
    _deliver(a, _frame(from_path=ASKER, to_path=MY_SESSION, msg_id=ASK_MSG, ask_id=ASK_ID, text="q?"))
    assert a._inbound_asks[(PEER, ASK_MSG)] == (ASK_ID, ASKER)
    out = _reply(mod, a, to=OTHER, in_reply_to=OTHER_MSG, ask_id=ASK_ID, status="done")
    assert out.startswith("Error:"), out


def test_a_status_frame_is_never_recorded_as_an_ask(monkeypatch):
    mod, a = _adapter()
    _deliver(
        a,
        _frame(from_path=ASKER, msg_id=ASK_MSG, ask_id=ASK_ID, status="working", text="still on it"),
        subject=f"agents.{PEER}.dm.{SELF}.ask",
    )
    assert a._inbound_asks == {}
