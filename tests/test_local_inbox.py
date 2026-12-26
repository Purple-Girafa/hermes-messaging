"""Local chat registry: handles, incarnation, close, cap."""

import pytest

import local_inbox as LI


def test_handle_is_stable_per_chat_and_distinct_between_chats():
    box = LI.LocalSessions()
    a = box.mint("key-a")
    b = box.mint("key-b")
    assert a != b and a.startswith(LI.HANDLE_PREFIX) and len(a) == len(LI.HANDLE_PREFIX) + 8
    assert box.mint("key-a") == a
    assert box.handles() == sorted([a, b])
    assert "key-a" not in a


def test_closed_chat_disappears_and_reopen_is_a_new_incarnation():
    box = LI.LocalSessions()
    first = box.mint("key-b")
    box.close("key-b")
    assert box.handles() == []
    with pytest.raises(LI.HandleUnavailable):
        box.resolve(first)
    assert box.mint("key-b") != first


def test_registry_cap_stops_listing_rather_than_evicting():
    box = LI.LocalSessions(max_open=2)
    box.mint("k1")
    box.mint("k2")
    with pytest.raises(LI.HandleUnavailable):
        box.mint("k3")


def test_resolve_returns_the_key_and_unknown_handles_refuse():
    box = LI.LocalSessions()
    h = box.mint("key-a", session_id="sid-a")
    assert box.resolve(h) == "key-a" and box.chat(h).session_id == "sid-a"
    with pytest.raises(LI.HandleUnavailable) as exc:
        box.resolve("chat-00000000")
    assert exc.value.reason == "unknown_handle"


class _Digest:
    def __init__(self, values):
        self.values = list(values)

    def hexdigest(self):
        return self.values.pop(0)


def test_a_digest_collision_redraws_the_handle_instead_of_sharing_one(monkeypatch):
    box = LI.LocalSessions()
    first = box.mint("key-a")
    taken = first[len(LI.HANDLE_PREFIX) :]
    # the first draw collides with a live handle, the next one is free
    draws = _Digest([taken + "0" * 24, "f" * 32])  # one object: each draw takes the next value
    monkeypatch.setattr(LI.hmac, "new", lambda *a, **k: draws)
    second = box.mint("key-b")
    assert second != first
    assert box.resolve(first) == "key-a" and box.resolve(second) == "key-b"
    assert box.handles() == sorted([first, second])


def test_a_permanent_collision_leaves_the_chat_unlisted_rather_than_rebound(monkeypatch):
    box = LI.LocalSessions()
    first = box.mint("key-a")
    taken = first[len(LI.HANDLE_PREFIX) :]
    draws = _Digest([taken + "0" * 24] * LI.MAX_MINT_TRIES)
    monkeypatch.setattr(LI.hmac, "new", lambda *a, **k: draws)
    with pytest.raises(LI.HandleUnavailable) as exc:
        box.mint("key-b")
    assert exc.value.reason == "handle_collision"
    assert box.handles() == [first] and box.resolve(first) == "key-a"


def test_a_chat_is_found_and_closed_by_its_session_id():
    box = LI.LocalSessions()
    h = box.mint("key-a", session_id="sid-a")
    assert box.has(h) and not box.has("chat-00000000") and not box.has("")
    assert box.handle_for("key-a") == h and box.handle_for("") == "" and box.handle_for("other") == ""
    assert box.close_id("sid-nope") is None
    assert box.close_id("sid-a") == h
    assert box.handles() == [] and box.handle_for("key-a") == "" and not box.has(h)


def test_the_session_id_learned_later_is_what_closes_the_chat():
    box = LI.LocalSessions()
    h = box.mint("key-a")
    assert box.mint("key-a", session_id="sid-a") == h
    assert box.close_id("sid-a") == h and box.handles() == []
