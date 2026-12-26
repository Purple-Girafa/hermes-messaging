"""a titled local chat is listed under its Hermes title and a readable handle.

The opaque ``chat-`` handle stays an address for as long as the chat is open; a
readable handle is resolved by registry membership, exactly as the opaque one.
"""

from __future__ import annotations

import sqlite3

import pytest
from test_delivery import LIVE_KEY
from test_local_inbox_e2e import (
    A_KEY,
    B_KEY,
    C_KEY,
    MIRA,
    Zeta,
    _adapter_with_inbox,
    _card_handles,
    _fire,
    _frame,
    _key,
    _open_two,
    _send,
)

import local_inbox as LI
import session_messaging as sm


def _state_db(monkeypatch, adapter, tmp_path, rows):
    """A Hermes state store whose ``sessions`` table holds ``(id, title, title_source)`` rows."""
    (tmp_path / "state.db").unlink(missing_ok=True)  # a second call rebuilds the store
    con = sqlite3.connect(tmp_path / "state.db")
    con.execute("CREATE TABLE sessions (id TEXT PRIMARY KEY, title TEXT, title_source TEXT)")
    con.executemany("INSERT INTO sessions VALUES (?, ?, ?)", rows)
    con.commit()
    con.close()
    monkeypatch.setattr(adapter, "_profile_home", tmp_path)


# -- the registry ---------------------------------------------------------------------


def test_a_title_renames_the_chat_and_the_opaque_handle_stays_an_alias():
    box = LI.LocalSessions()
    opaque = box.mint("key-a", session_id="sid-a")
    handle = box.set_title("key-a", "Check NATS chat list handle")
    assert handle == "check-nats-chat-list-handle" and sm.SESSION_RE.fullmatch(handle)
    assert box.handles() == [handle] and box.handle_for("key-a") == handle
    assert box.chat(handle).title == "Check NATS chat list handle"
    # the original address still resolves to the same chat
    assert box.has(opaque) and box.resolve(opaque) == "key-a" and box.resolve(handle) == "key-a"
    assert opaque not in box.handles()


def test_an_untitled_chat_keeps_its_opaque_handle_and_no_title():
    box = LI.LocalSessions()
    opaque = box.mint("key-a")
    assert box.set_title("key-a", "") == opaque and box.handles() == [opaque]
    assert box.chat(opaque).title == "" and box.set_title("key-nope", "Titled") == ""


def test_a_clash_takes_a_short_suffix_and_no_two_chats_share_a_name():
    box = LI.LocalSessions()
    box.mint("key-a", session_id="sid-a")
    box.mint("key-b", session_id="sid-b")
    first = box.set_title("key-a", "Fetch NATS chat handle")
    second = box.set_title("key-b", "Fetch NATS chat handle")
    assert (first, second) == ("fetch-nats-chat-handle", "fetch-nats-chat-handle-2")
    assert box.resolve(first) == "key-a" and box.resolve(second) == "key-b"


def test_a_later_title_renames_again_and_earlier_handles_stay_aliases():
    box = LI.LocalSessions()
    opaque = box.mint("key-a", session_id="sid-a")
    first = box.set_title("key-a", "First title")
    second = box.set_title("key-a", "Second title")
    assert (first, second) == ("first-title", "second-title")
    assert box.handles() == [second]
    for name in (opaque, first, second):
        assert box.has(name) and box.resolve(name) == "key-a"
    # the same title again changes nothing
    assert box.set_title("key-a", "Second title") == second and box.handles() == [second]


def test_a_cleared_title_puts_the_chat_back_on_its_opaque_handle():
    box = LI.LocalSessions()
    opaque = box.mint("key-a")
    readable = box.set_title("key-a", "Some title")
    assert box.set_title("key-a", "") == opaque and box.chat(opaque).title == ""
    assert box.has(readable) and box.resolve(readable) == "key-a"


def test_closing_drops_every_name_of_the_chat():
    box = LI.LocalSessions()
    opaque = box.mint("key-a", session_id="sid-a")
    readable = box.set_title("key-a", "Some title")
    renamed = box.set_title("key-a", "Other title")
    assert box.close_id("sid-a") == renamed
    assert box.handles() == [] and not any(box.has(n) for n in (opaque, readable, renamed))
    assert box.handle_for("key-a") == "" and box.set_title("key-a", "Late title") == ""


@pytest.mark.parametrize(
    ("title", "expected"),
    [
        ("Check NATS chat list handle", "check-nats-chat-list-handle"),
        ("  Fetch   NATS\tchat handle  ", "fetch-nats-chat-handle"),
        ("Résumé über naïve façades", "resume-uber-naive-facades"),  # accents fold to base letters
        ("Fix bug 42 (urgent!)", "fix-bug-42-urgent"),
        ("A" * 40, "a" * 32),
        ("main", "main-2"),  # reserved: taken like a clash
        ("Chat summary", ""),  # the chat- prefix stays for chats without a title
        ("!!!", ""),  # nothing left to make a name of
        ("总结", ""),  # the session grammar has only ascii letters and digits
    ],
)
def test_readable_handles_follow_the_session_name_grammar(title, expected):
    assert LI.readable_handle(title, {}) == expected
    assert expected == "" or sm.SESSION_RE.fullmatch(expected)


def test_a_readable_handle_never_takes_a_live_name_even_a_long_one():
    taken = {"fetch-nats-chat-handle": object(), "fetch-nats-chat-handle-2": object()}
    assert LI.readable_handle("Fetch NATS chat handle", taken) == "fetch-nats-chat-handle-3"
    long = "a" * 32
    assert LI.readable_handle("a" * 40, {long: object()}) == "a" * 30 + "-2"


# -- through the adapter ----------------------------------------------------------------


def test_the_list_shows_the_title_or_a_placeholder_and_marks_the_calling_chat(monkeypatch, tmp_path):
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch)
    a_opaque, b_opaque = _open_two(monkeypatch, ctx, adapter)
    _key(monkeypatch, A_KEY)  # A is the calling chat throughout

    # no title yet: both opaque, one placeholder each
    listed = mod.nats_chat_list_tool({}, session_id="sid-a")
    assert a_opaque in listed and b_opaque in listed and listed.count("(no title yet)") == 2

    # Hermes titles chat B: the next list shows the title and the readable address
    _state_db(monkeypatch, adapter, tmp_path, [("sid-b", "Fetch NATS chat handle", "llm")])
    listed = mod.nats_chat_list_tool({}, session_id="sid-a")
    a_line, b_line = [ln for ln in listed.splitlines() if ln.startswith("- ")]
    assert a_line == "- %s  (no title yet)  (this chat)" % a_opaque
    assert b_line == '- fetch-nats-chat-handle  "Fetch NATS chat handle"'
    assert b_opaque not in listed  # the address shown is the readable one

    # the card lists the readable handle; the opaque one is not advertised twice
    assert _card_handles(adapter) == ["main", a_opaque, "fetch-nats-chat-handle"]

    # a later title renames again: the list and the card follow, old addresses still resolve
    _state_db(monkeypatch, adapter, tmp_path, [("sid-b", "Second title", "user")])
    assert "second-title" in mod.nats_chat_list_tool({}, session_id="sid-a")
    assert _card_handles(adapter) == ["main", a_opaque, "second-title"]
    box = adapter._local_inbox
    assert all(box.resolve(n) == B_KEY for n in (b_opaque, "fetch-nats-chat-handle", "second-title"))


def test_a_frame_to_a_readable_handle_reaches_that_chat_only_and_never_a_conversation(monkeypatch, tmp_path):
    caps = {"session_open": {"max_sessions": 1, "max_per_peer": 1, "opens_per_peer": 1}}
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch, caps, senders=(Zeta, MIRA))
    _a, b_opaque = _open_two(monkeypatch, ctx, adapter)
    _key(monkeypatch, C_KEY)
    _fire(ctx, "on_session_open", session_id="sid-c")
    c_handle = adapter.local_inbox_handle()
    _state_db(monkeypatch, adapter, tmp_path, [("sid-b", "Fetch NATS chat handle", "llm")])
    mod.nats_chat_list_tool({}, session_id="sid-a")  # the list is where titles are read
    assert adapter._local_inbox.has("fetch-nats-chat-handle") and adapter._local_inbox.has(b_opaque)

    # the readable handle, its opaque alias, and an untitled sibling: each lands in its own chat
    for name, key in (("fetch-nats-chat-handle", B_KEY), (b_opaque, B_KEY), (c_handle, C_KEY)):
        _send(adapter, mod, Zeta, _frame(name, "msg-to-%s-0001" % name[6:]))
        assert ctx.injected[-1]["session_key"] == key
    assert len(ctx.injected) == 3
    # ... under caps that allow one conversation: none was opened or charged
    assert adapter._conv.count() == 0
    assert not adapter._counters.get("session_conv_opened") and not adapter._counters.get("session_conv_refused")
    assert _nacks(adapter) == []
    # a second authorized sender reaches it too; nobody became its owner
    _send(adapter, mod, MIRA, _frame("fetch-nats-chat-handle", "msg-mira-titled1", sender=MIRA))
    assert len(ctx.injected) == 4 and ctx.injected[-1]["session_key"] == B_KEY and adapter._conv.count() == 0

    # the sibling tool path follows the rename: B answers A and is stamped with B's readable address
    _key(monkeypatch, B_KEY)
    sent = mod.nats_chat_send_tool({"to": _a, "text": "hello A"}, session_id="sid-b")
    assert sent == "Sent to %s from %s/host/fetch-nats-chat-handle." % (_a, sent.split("/")[0].split(" from ")[1])
    assert ctx.injected[-1]["session_key"] == A_KEY

    # closed: the readable name is retired. A frame to it is refused like an unknown
    # handle (the after B is closed its old address is refused and
    # nothing is delivered elsewhere) — no chat, no conversation, no main.
    _key(monkeypatch, None)
    _fire(ctx, "on_session_finalize", session_id="sid-b")
    before = len(ctx.injected)
    _send(adapter, mod, Zeta, _frame("fetch-nats-chat-handle", "msg-gone-titled01"))
    assert len(ctx.injected) == before and adapter._conv.count() == 0
    assert not adapter._counters.get("session_conv_opened")
    assert adapter._counters.get("local_handle_closed") == 1
    gone = _nacks(adapter)
    assert len(gone) == 1 and gone[0]["in_reply_to"] == "msg-gone-titled01"
    assert gone[0]["session_error"] == "unknown_session"


def test_a_readable_name_does_not_shadow_a_live_peer_conversation(monkeypatch, tmp_path):
    caps = {"session_open": {"max_sessions": 4, "max_per_peer": 4, "opens_per_peer": 4}}
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch, caps)
    a_handle, _b = _open_two(monkeypatch, ctx, adapter)
    conv = "fetch-nats-chat-handle"
    _send(adapter, mod, Zeta, _frame(conv, "msg-conv-shadow1"))
    assert adapter._conv.count() == 1
    assert [n for n, _o in adapter._conv.entries(adapter._conv_now())] == [conv]

    # B gets that very title: the live conversation's name is taken, the chat suffixes
    _state_db(monkeypatch, adapter, tmp_path, [("sid-b", "Fetch NATS chat handle", "llm")])
    _key(monkeypatch, A_KEY)
    listed = mod.nats_chat_list_tool({}, session_id="sid-a")
    assert "fetch-nats-chat-handle-2" in listed
    box = adapter._local_inbox
    assert not box.has(conv) and box.resolve("fetch-nats-chat-handle-2") == B_KEY

    # the conversation still resolves and is listed once, next to the chat's name
    handles = _card_handles(adapter)
    assert handles.count(conv) == 1 and handles.count("fetch-nats-chat-handle-2") == 1
    assert handles == ["main", a_handle, "fetch-nats-chat-handle-2", conv]
    before = len(ctx.injected)
    _send(adapter, mod, Zeta, _frame(conv, "msg-conv-shadow2"))
    assert len(ctx.injected) == before and adapter._conv.count() == 1
    assert adapter._counters.get("session_conv_opened") == 1  # the frame stayed a conversation


def test_without_a_conversation_registry_a_title_still_names_the_chat(monkeypatch, tmp_path):
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch, {"session_open": {"enabled": False}})
    _open_two(monkeypatch, ctx, adapter)
    assert adapter._conv is None
    _state_db(monkeypatch, adapter, tmp_path, [("sid-b", "Fetch NATS chat handle", "llm")])
    _key(monkeypatch, A_KEY)
    assert "fetch-nats-chat-handle" in mod.nats_chat_list_tool({}, session_id="sid-a")


def test_a_chat_cannot_message_itself_through_one_of_its_own_aliases(monkeypatch, tmp_path):
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch)
    _open_two(monkeypatch, ctx, adapter)
    _state_db(monkeypatch, adapter, tmp_path, [("sid-b", "Fetch NATS chat handle", "llm")])
    _key(monkeypatch, B_KEY)
    listed = mod.nats_chat_list_tool({}, session_id="sid-b")  # B's own listing, after the rename
    b_opaque = adapter._local_inbox.chat("fetch-nats-chat-handle").opaque
    assert b_opaque not in listed
    for target in ("fetch-nats-chat-handle", b_opaque):
        assert "itself" in mod.nats_chat_send_tool({"to": target, "text": "loop"}, session_id="sid-b")
    assert ctx.injected == []


def test_the_live_session_and_messaging_chats_get_neither_a_handle_nor_a_title_listing(monkeypatch, tmp_path):
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch)
    box = adapter._local_inbox
    _state_db(
        monkeypatch,
        adapter,
        tmp_path,
        [("sid-live", "Owner chat", "user"), ("sid-tg", "Telegram chat", "llm"), ("sid-api", "Api chat", "llm")],
    )
    for key, sid, platform in (
        (LIVE_KEY, "sid-live", "cli"),
        (LIVE_KEY, "sid-live", "telegram"),
        ("agent:main:telegram:dm:aaaa", "sid-tg", "cli"),
        ("agent:main:api_server:dm:aaaa", "sid-api", "cli"),
    ):
        _key(monkeypatch, key)
        _fire(ctx, "on_session_open", session_id=sid, platform=platform)
        assert "No open local chats" in mod.nats_chat_list_tool({}, session_id=sid)
    assert box.handles() == []
    assert not box.has("owner-chat") and not box.has("telegram-chat") and not box.has("api-chat")
    assert _card_handles(adapter) == ["main"]


def test_a_missing_or_unreadable_state_store_leaves_the_handles_as_they_are(monkeypatch, tmp_path):
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch)
    a, b = _open_two(monkeypatch, ctx, adapter)
    _key(monkeypatch, A_KEY)

    monkeypatch.setattr(adapter, "_profile_home", tmp_path)  # no state.db at all
    assert "- %s  (no title yet)  (this chat)" % a in mod.nats_chat_list_tool({}, session_id="sid-a")

    (tmp_path / "state.db").write_bytes(b"not a sqlite file")
    assert mod.nats_chat_list_tool({}, session_id="sid-a").count("(no title yet)") == 2
    con = sqlite3.connect(tmp_path / "old.db")
    con.execute("CREATE TABLE sessions (id TEXT PRIMARY KEY)")  # an older schema: no title column
    con.commit()
    con.close()
    (tmp_path / "state.db").write_bytes((tmp_path / "old.db").read_bytes())
    assert _card_handles(adapter) == ["main", *sorted([a, b])]
    assert adapter._local_inbox.handles() == sorted([a, b])


def _nacks(adapter):
    return [p for _s, p in adapter._nc.published if isinstance(p, dict) and "in_reply_to" in p and "session_error" in p]
