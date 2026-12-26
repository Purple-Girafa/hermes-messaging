"""The loop breaker must never drop a native ask by a TEXT comparison.

A caller legitimately asks the same sentence twice ("what's the weather" two
turns in a row - normal for a voice gateway). The text-equality breaker read
the second ask as a duplicate and turned it into silence. A native ask (a
schema-valid msg_id AND ask_id in the envelope) is a request: it is admitted
however often its text repeats, and its only dedup is an exact msg_id replay
inside a bounded window. The text and echo-fragment breakers stay for frames
that carry no ids.
"""

import asyncio

from test_adapter_behavior import FakeMsg, FakeNatsClient, _load_adapter_module

PEER = "bot-channel"
ASK_SUBJECT = "agents.bot-channel.dm.cygnus.ask"
DM_SUBJECT = "agents.bot-channel.dm.cygnus.reply"


def _adapter():
    adapter_mod, PlatformConfig = _load_adapter_module()
    adapter = adapter_mod.NatsAdapter(PlatformConfig())
    adapter._user = "cygnus"
    adapter._nc = FakeNatsClient()
    return adapter


def _ask(text, msg_id, ask_id):
    return FakeMsg(
        ASK_SUBJECT,
        {"v": 1, "type": "dm", "from": PEER, "to": "cygnus", "text": text, "msg_id": msg_id, "ask_id": ask_id},
    )


def test_the_same_sentence_asked_twice_with_a_new_msg_id_is_delivered():
    """identical text, fresh msg_id/ask_id - a new request, not a duplicate."""
    adapter = _adapter()
    asyncio.run(adapter._on_message(_ask("what's the weather", "msg-0001", "ask-0001")))
    assert len(adapter.handled_events) == 1

    asyncio.run(adapter._on_message(_ask("what's the weather", "msg-0002", "ask-0002")))
    assert len(adapter.handled_events) == 2


def test_an_exact_msg_id_replay_is_dropped():
    """The one drop that remains for an ask: the same msg_id delivered again."""
    adapter = _adapter()
    first = _ask("what's the weather", "msg-0001", "ask-0001")
    asyncio.run(adapter._on_message(first))
    assert len(adapter.handled_events) == 1

    asyncio.run(adapter._on_message(first))
    assert len(adapter.handled_events) == 1


def test_a_msg_id_replay_with_altered_text_is_still_dropped():
    """The window keys on (peer, msg_id); a re-delivery is the same frame even
    if its text was edited on the way."""
    adapter = _adapter()
    asyncio.run(adapter._on_message(_ask("what's the weather", "msg-0001", "ask-0001")))
    assert len(adapter.handled_events) == 1

    asyncio.run(adapter._on_message(_ask("what's the weather?", "msg-0001", "ask-0001")))
    assert len(adapter.handled_events) == 1


def test_an_ask_repeating_our_last_outbound_text_is_delivered():
    """The echo-fragment breaker compares against our own last outbound text;
    an ask is a new request even when it repeats our words."""
    adapter = _adapter()
    sent = asyncio.run(adapter.send(PEER, "Idle - no action."))
    assert sent.success is True

    asyncio.run(adapter._on_message(_ask("Idle - no action.", "msg-0003", "ask-0003")))
    assert len(adapter.handled_events) == 1


def test_an_id_less_duplicate_dm_is_still_dropped():
    """Issue must not regress: a byte-identical repeat with no ids stays a
    loop fragment and the reply it would open stays suppressed."""
    adapter = _adapter()
    payload = {"v": 1, "type": "dm", "from": PEER, "to": "cygnus", "text": "Idle - no action."}
    asyncio.run(adapter._on_message(FakeMsg(DM_SUBJECT, payload)))
    assert len(adapter.handled_events) == 1

    asyncio.run(adapter._on_message(FakeMsg(DM_SUBJECT, payload)))
    assert len(adapter.handled_events) == 1

    result = asyncio.run(adapter.send(PEER, "ack"))
    assert result.success is True
    assert adapter._nc.published == []


def test_an_echo_fragment_for_a_non_ask_still_drops():
    """A peer echoing our last outbound text back without ids is a relay loop."""
    adapter = _adapter()
    sent = asyncio.run(adapter.send(PEER, "Idle - no action."))
    assert sent.success is True

    echo = FakeMsg(
        DM_SUBJECT,
        {"v": 1, "type": "dm", "from": PEER, "to": "cygnus", "text": "Idle - no action."},
    )
    asyncio.run(adapter._on_message(echo))
    assert adapter.handled_events == []
    # The echo is dropped and the reply it would have triggered is suppressed.
    result = asyncio.run(adapter.send(PEER, "reply to echo"))
    assert result.success is True
    assert len(adapter._nc.published) == 1  # only the first outbound


def test_the_msg_id_window_is_bounded_by_time_and_size():
    """The window only has to catch a re-delivery: old ids fall out, and the
    window never grows without a limit."""
    adapter = _adapter()
    assert adapter._ask_replay("peer-a", "msg-0001", now=100.0) is False
    assert adapter._ask_replay("peer-a", "msg-0001", now=101.0) is True
    # Another peer reusing the same msg_id is a different frame.
    assert adapter._ask_replay("peer-b", "msg-0001", now=101.0) is False
    # Past the TTL, measured from the last sighting (the replay at 101.0
    # refreshed it), the id is forgotten: a very late retry is admitted.
    assert adapter._ask_replay("peer-a", "msg-0001", now=101.0 + adapter._ask_seen_ttl_s + 1) is False
    # The entry count is capped: the oldest ids are evicted first.
    for i in range(adapter._ask_seen_max + 8):
        adapter._ask_replay("peer-c", f"msg-{i:06d}", now=500.0)
    assert len(adapter._ask_seen) <= adapter._ask_seen_max
