"""a closed chat's name is out of circulation for the life of the process.

Retirement is kept bounded: the oldest released names go first past the cap, and
with them the guarantee (documented and tested here).

The title sync runs from tools and from the heartbeat card. The conversation
registry is loop-only, so the sync only READS it in both places: tool threads
never mutate it (`entries(now)` already filters idle entries), and the loop keeps
expiry for itself.
"""

from __future__ import annotations

from test_local_inbox_e2e import (
    A_KEY,
    B_KEY,
    C_KEY,
    LABEL,
    MIRA,
    Zeta,
    _adapter_with_inbox,
    _card_handles,
    _fire,
    _frame,
    _key,
    _nacks,
    _open_two,
    _send,
)
from test_local_inbox_names import _state_db

import conversation_sessions as CS
import local_inbox as LI

# -- the registry ----------------------------------------------------------------------


def test_a_closed_chats_name_is_never_issued_to_a_later_chat():
    box = LI.LocalSessions()
    b_opaque = box.mint("key-b", session_id="sid-b")
    foo = box.set_title("key-b", "Foo")
    assert foo == "foo"
    box.close_id("sid-b")
    # the closed chat's names are retained, oldest released first
    assert box.closed_names() == [foo, b_opaque]
    assert box.was_closed("foo") and box.was_closed(b_opaque)

    # a different chat with the same title gets a suffixed name, never the old one
    box.mint("key-c", session_id="sid-c")
    got = box.set_title("key-c", "Foo")
    assert got != "foo" and got == "foo-2"
    assert not box.has("foo") and box.has(got) and box.resolve(got) == "key-c"


def test_reopening_the_same_session_key_never_brings_the_old_name_back():
    box = LI.LocalSessions()
    b_opaque = box.mint("key-b", session_id="sid-b")
    first = box.set_title("key-b", "Foo")
    assert first == "foo"
    box.close("key-b")
    reopened = box.mint("key-b")  # a reopened chat is a new incarnation: a fresh handle
    assert reopened != b_opaque and not box.has(b_opaque)
    assert box.set_title("key-b", "Foo") == "foo-2"  # never the old name
    assert not box.has("foo") and box.was_closed("foo")


def test_retained_closed_names_are_bounded_oldest_released_first():
    box = LI.LocalSessions(max_closed=4)
    released = []
    for i in range(4):
        key = "key-%d" % i
        opaque = box.mint(key, session_id="sid-%d" % i)
        released.append(box.set_title(key, "closed name %d" % i))
        released.append(opaque)
        box.close(key)
    # two names per closed chat: after the 3rd close the oldest are evicted first
    assert len(box.closed_names()) == 4
    assert "closed-name-0" not in box.closed_names() and "closed-name-1" not in box.closed_names()
    assert "closed-name-2" in box.closed_names() and "closed-name-3" in box.closed_names()

    # past the cap the guarantee goes with the name: the evicted one is reissuable,
    # the retained one still blocks another chat from taking it bare
    box.mint("key-old", session_id="sid-old")
    assert box.set_title("key-old", "closed name 0") == "closed-name-0"
    box.mint("key-new", session_id="sid-new")
    assert box.set_title("key-new", "closed name 2") == "closed-name-2-2"


def test_a_title_returning_is_still_the_chats_own_name_not_a_suffix():
    box = LI.LocalSessions()
    box.mint("key-a", session_id="sid-a")
    one = box.set_title("key-a", "Alpha title one")
    two = box.set_title("key-a", "Beta")
    assert (one, two) == ("alpha-title-one", "beta")
    assert box.set_title("key-a", "Alpha title one") == one  # its own name, not a suffix


def test_an_untitled_close_retires_only_its_opaque_name():
    box = LI.LocalSessions()
    opaque = box.mint("key-b")
    box.close("key-b")
    assert box.closed_names() == [opaque] and box.was_closed(opaque)


# -- through the adapter -----------------------------------------------------------------


def test_a_frame_to_a_closed_chats_name_is_refused_and_lands_nowhere(monkeypatch, tmp_path):
    caps = {"session_open": {"max_sessions": 1, "max_per_peer": 1, "opens_per_peer": 1}}
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch, caps, senders=(Zeta, MIRA))
    _a, b_opaque = _open_two(monkeypatch, ctx, adapter)
    _state_db(monkeypatch, adapter, tmp_path, [("sid-b", "Fetch NATS chat handle", "llm")])
    _key(monkeypatch, A_KEY)
    mod.nats_chat_list_tool({}, session_id="sid-a")  # the list is where titles are read
    assert adapter._local_inbox.resolve("fetch-nats-chat-handle") == B_KEY
    _key(monkeypatch, None)
    _fire(ctx, "on_session_finalize", session_id="sid-b")

    # a frame to the closed chat's readable name: refused behind the NACK guards,
    # and nothing lands in another chat, in a conversation, or in main
    before = len(ctx.injected)
    _send(adapter, mod, Zeta, _frame("fetch-nats-chat-handle", "msg-gone-read01"))
    assert len(ctx.injected) == before
    assert adapter._conv.count() == 0  # no conversation opened or charged
    assert not adapter._counters.get("session_conv_opened")
    assert adapter._counters.get("local_handle_closed") == 1
    nacks = _nacks(adapter)
    assert len(nacks) == 1
    assert nacks[0]["in_reply_to"] == "msg-gone-read01"
    assert nacks[0]["session_error"] == "unknown_session"
    assert nacks[0]["to_path"] == "%s/%s/work-1" % (Zeta, LABEL)

    # the opaque address of the same closed chat is refused the same way
    _send(adapter, mod, MIRA, _frame(b_opaque, "msg-gone-ophan01", sender=MIRA))
    assert len(ctx.injected) == before and adapter._conv.count() == 0
    assert adapter._counters.get("local_handle_closed") == 2
    assert len(_nacks(adapter)) == 2


def test_a_frame_to_a_closed_chats_name_stays_refused_with_the_switch_off(monkeypatch, tmp_path):
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch, {"session_open": {"enabled": False}})
    assert adapter._conv is None
    _a, _b = _open_two(monkeypatch, ctx, adapter)
    _state_db(monkeypatch, adapter, tmp_path, [("sid-b", "Foo", "llm")])
    _key(monkeypatch, A_KEY)
    mod.nats_chat_list_tool({}, session_id="sid-a")
    _key(monkeypatch, None)
    _fire(ctx, "on_session_finalize", session_id="sid-b")
    before = len(ctx.injected)
    _send(adapter, mod, Zeta, _frame("foo", "msg-gone-offx01"))
    assert len(ctx.injected) == before
    assert adapter._counters.get("local_handle_closed") == 1
    nacks = _nacks(adapter)
    assert len(nacks) == 1 and nacks[0]["session_error"] == "unknown_session"


def test_the_send_tool_refuses_the_retired_name_and_delivers_the_new_one(monkeypatch, tmp_path):
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch)
    _a, _b = _open_two(monkeypatch, ctx, adapter)
    _key(monkeypatch, C_KEY)
    _fire(ctx, "on_session_open", session_id="sid-c")
    _state_db(monkeypatch, adapter, tmp_path, [("sid-b", "Foo", "llm")])
    _key(monkeypatch, A_KEY)
    mod.nats_chat_list_tool({}, session_id="sid-a")
    assert adapter._local_inbox.resolve("foo") == B_KEY
    _key(monkeypatch, None)
    _fire(ctx, "on_session_finalize", session_id="sid-b")
    _state_db(monkeypatch, adapter, tmp_path, [("sid-c", "Foo", "user")])
    mod.nats_chat_list_tool({}, session_id="sid-a")
    box = adapter._local_inbox
    assert not box.has("foo") and box.was_closed("foo")
    assert box.resolve("foo-2") == C_KEY
    _key(monkeypatch, A_KEY)  # the sender is always the calling chat, never a tool argument

    # a sender holding the old name (from B's card or list) is refused, nothing lands
    res = mod.nats_chat_send_tool({"to": "foo", "text": "late hello"})
    assert "Refused" in res and "unknown_handle" in res
    assert ctx.injected == []
    # the later chat with the same title is reached under its own (suffixed) name
    sent = mod.nats_chat_send_tool({"to": "foo-2", "text": "hello C"})
    assert sent.startswith("Sent to foo-2")
    assert ctx.injected[-1]["session_key"] == C_KEY
    # the card lists C under its own name; B and its name are gone; main first
    assert _card_handles(adapter) == ["main", _a, "foo-2"]


def test_nats_chat_list_does_not_mutate_the_conversation_registry(monkeypatch, tmp_path):
    # the registry is loop-only: a tool thread reads it, never mutates it. The sync
    # reads a filtered view (entries(now) already drops idle entries) and leaves
    # expiry to the loop, as the card does.
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch)
    _open_two(monkeypatch, ctx, adapter)
    monkeypatch.setattr(adapter, "_profile_home", tmp_path)  # no state.db: titles unchanged
    conv = adapter._conv
    assert conv is not None
    now = adapter._conv_now()
    conv._entries["idle-conv-name"] = CS._Entry(
        owner=Zeta, opened=now - 100.0, last_seen=now - CS.DEFAULT_IDLE_TTL_S - 60.0
    )
    calls: list = []
    monkeypatch.setattr(conv, "expire", lambda now_s: calls.append(now_s))

    mod.nats_chat_list_tool({}, session_id="sid-a")
    assert calls == []  # the list never expires anything
    assert "idle-conv-name" in conv._entries  # the idle entry is filtered, not dropped

    # the loop keeps expiry for itself: the card build still expires
    _card_handles(adapter)
    assert len(calls) == 1
