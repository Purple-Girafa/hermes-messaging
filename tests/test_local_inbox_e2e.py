"""local sibling delivery through the adapter, with the real tools and lifecycle."""

from __future__ import annotations

from test_delivery import LIVE_KEY, SELF, FakeCtx, _adapter, _deliver

LABEL = "host"
Zeta = "bot-zeta"
MIRA = "mira"
A_KEY = "agent:main:local:dm:aaaa"
B_KEY = "agent:main:local:dm:bbbb"
C_KEY = "agent:main:local:dm:cccc"


class HookCtx(FakeCtx):
    def __init__(self):
        super().__init__()
        self.hooks = {}

    def register_hook(self, name, callback, **kw):
        self.hooks.setdefault(name, []).append(callback)
        return None


def _key(monkeypatch, key):
    if key is None:
        monkeypatch.delenv("HERMES_SESSION_KEY", raising=False)
    else:
        monkeypatch.setenv("HERMES_SESSION_KEY", key)


def _fire(ctx, name, **kw):
    # core fires on_session_open with the chat's surface and the close hooks with its session id
    if name == "on_session_open":
        kw.setdefault("platform", "cli")
    for cb in ctx.hooks.get(name, []):
        cb(**kw)


def _adapter_with_inbox(monkeypatch, extra=None, ctx=None, senders=(Zeta,)):
    ctx = ctx or HookCtx()
    cfg = {"local_inbox": True, "host_label": LABEL}
    cfg.update(extra or {})
    mod, adapter, _state = _adapter(extra=cfg, ctx=ctx)
    monkeypatch.setattr(mod, "_active_adapter", lambda: adapter)
    adapter._is_sender_authorized = lambda uid, *a, **k: uid in senders
    return mod, adapter, ctx


def _open_two(monkeypatch, ctx, adapter):
    _key(monkeypatch, A_KEY)
    _fire(ctx, "on_session_open", session_id="sid-a")
    a = adapter.local_inbox_handle()
    _key(monkeypatch, B_KEY)
    _fire(ctx, "on_session_open", session_id="sid-b")
    b = adapter.local_inbox_handle()
    assert a and b and a != b
    return a, b


def _address(handle, agent=SELF):
    return "%s/%s/%s" % (agent, LABEL, handle)


def _frame(handle, msg_id="msg-inbound0001", sender=Zeta, **kw):
    """A session frame from ``sender``; ``None`` drops a field."""

    body = {
        "text": "from %s to %s" % (sender, handle),  # distinct: the duplicate loop breaker is off for this test
        "msg_id": msg_id,
        "to_path": _address(handle),
        "from_path": "%s/%s/work-1" % (sender, LABEL),
    }
    body.update(kw)
    for name in [k for k, v in body.items() if v is None]:  # None removes a field
        del body[name]
    return body


def _send(adapter, mod, sender, body):
    _deliver(adapter, mod, "agents.%s.dm.%s.session" % (sender, SELF), body)


def _nacks(adapter):
    # a NACK's shape (build_nack): the heartbeat card also carries a session_error key
    return [p for _s, p in adapter._nc.published if isinstance(p, dict) and "in_reply_to" in p and "session_error" in p]


def _card_handles(adapter):
    return [i["handle"] for i in adapter._identity_card_payload()["instances"]]


def test_two_chats_are_listed_and_delivered_as_labelled_turns(monkeypatch):
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch)
    a_handle, b_handle = _open_two(monkeypatch, ctx, adapter)

    # A lists both, and its own is marked
    _key(monkeypatch, A_KEY)
    listed = mod.nats_chat_list_tool({})
    assert a_handle in listed and b_handle in listed
    assert listed.count("(this chat)") == 1

    # A -> B is local and in process: B gets one labelled input turn, A gets nothing
    sent = mod.nats_chat_send_tool({"to": b_handle, "text": "hello B"})
    assert "Sent to %s from %s." % (b_handle, _address(a_handle)) == sent
    assert len(ctx.injected) == 1
    turn = ctx.injected[0]
    assert turn["session_key"] == B_KEY and turn["role"] == "user"
    assert 'source="nats"' in turn["content"] and "hello B" in turn["content"]
    # the envelope names the sender: A's own address, never a tool argument
    assert 'from="%s"' % _address(a_handle) in turn["content"]

    # B answers A on the sibling path: nats_chat_send with A's handle
    _key(monkeypatch, B_KEY)
    reply = mod.nats_chat_send_tool({"to": a_handle, "text": "hello A"})
    assert reply == "Sent to %s from %s." % (a_handle, _address(b_handle))
    assert len(ctx.injected) == 2 and ctx.injected[1]["session_key"] == A_KEY
    # the tool text names that path and does not send the chat to nats_reply
    assert "nats_reply" not in mod._TOOLS["nats_chat_send"][1]
    assert "nats_chat_send" not in mod._TOOLS["nats_chat_send"][1].split("To answer")[0]

    # self-send and a closed address are refused; nothing falls back to main
    assert "itself" in mod.nats_chat_send_tool({"to": b_handle, "text": "loop"})
    _key(monkeypatch, None)  # a close hook does not promise a bound key
    _fire(ctx, "on_session_finalize", session_id="sid-b")
    _key(monkeypatch, A_KEY)
    assert "Refused" in mod.nats_chat_send_tool({"to": b_handle, "text": "late"})
    assert len(ctx.injected) == 2
    assert all(t["session_key"] != LIVE_KEY for t in ctx.injected)


def test_inbound_frame_for_a_local_handle_lands_in_that_chat_only(monkeypatch):
    # small conversation caps: the local path must never charge them
    caps = {"session_open": {"max_sessions": 1, "max_per_peer": 1, "opens_per_peer": 1}}
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch, caps, senders=(Zeta, MIRA))
    a_handle, b_handle = _open_two(monkeypatch, ctx, adapter)
    _key(monkeypatch, C_KEY)
    _fire(ctx, "on_session_open", session_id="sid-c")
    c_handle = adapter.local_inbox_handle()
    assert adapter._conv is not None

    # three distinct chats from one sender, under caps that allow one: all three deliver
    for handle, key in ((a_handle, A_KEY), (b_handle, B_KEY), (c_handle, C_KEY)):
        _send(adapter, mod, Zeta, _frame(handle, "msg-%s-0001" % handle[6:]))
        assert ctx.injected[-1]["session_key"] == key
    assert len(ctx.injected) == 3
    # ... and no conversation entry was opened or charged for any of them
    assert adapter._conv.count() == 0
    assert not adapter._counters.get("session_conv_opened")
    assert not adapter._counters.get("session_conv_refused")

    # a second authorized sender reaches the same handle; nobody became its owner
    _send(adapter, mod, MIRA, _frame(b_handle, "msg-mira-00001", sender=MIRA))
    assert len(ctx.injected) == 4 and ctx.injected[-1]["session_key"] == B_KEY
    assert adapter._conv.count() == 0

    # the card lists each local handle once, and drops it when the chat closes
    card = _card_handles(adapter)
    assert card[0] == "main" and card.count(b_handle) == 1
    _key(monkeypatch, None)
    _fire(ctx, "on_session_finalize", session_id="sid-b")
    assert b_handle not in _card_handles(adapter)
    assert adapter._conv.count() == 0

    # a chat- name that is NOT live is not a local handle: R3, the ordinary conversation
    # path decides it (here: refused by the caps), never a local NACK, never a turn
    before = len(ctx.injected)
    _send(adapter, mod, Zeta, _frame("chat-00000000", "msg-unknown-001"))
    assert len(ctx.injected) == before and _nacks(adapter) == []
    assert adapter._counters.get("session_conv_opened") == 1
    assert adapter._conv.count() == 1


def test_delivery_works_with_the_conversation_registry_off(monkeypatch):
    # session_open false: no conversation registry at all, and the handle is still reachable
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch, {"session_open": {"enabled": False}})
    assert adapter._conv is None
    _a, b_handle = _open_two(monkeypatch, ctx, adapter)
    assert b_handle in _card_handles(adapter)  # advertised only because it can be delivered to
    _send(adapter, mod, Zeta, _frame(b_handle))
    assert len(ctx.injected) == 1 and ctx.injected[0]["session_key"] == B_KEY
    _send(adapter, mod, Zeta, _frame("chat-00000000", "msg-unknown-002"))
    assert len(ctx.injected) == 1 and len(_nacks(adapter)) == 1


def test_a_peer_opened_conversation_named_chat_prefix_is_still_a_conversation(monkeypatch):
    # not in the registry: the ordinary conversation path, exactly as on main
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch)
    _open_two(monkeypatch, ctx, adapter)
    name = "chat-aaaa1111"
    assert not adapter._local_inbox.has(name)
    _send(adapter, mod, Zeta, _frame(name, "msg-conv-000001"))
    assert ctx.injected == []  # nothing was injected into a chat
    assert not adapter._counters.get("local_handle_unknown")
    assert adapter._counters.get("session_conv_opened") == 1
    assert _nacks(adapter) == []
    assert _card_handles(adapter).count(name) == 1  # listed once, as a conversation


def test_an_unauthorized_sender_is_nacked_and_nothing_is_delivered(monkeypatch):
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch, senders=())
    _a, b_handle = _open_two(monkeypatch, ctx, adapter)
    _send(adapter, mod, Zeta, _frame(b_handle))
    assert ctx.injected == []
    assert len(_nacks(adapter)) == 1 and _nacks(adapter)[0]["session_error"] == "unknown_session"
    assert adapter._counters.get("local_sender_refused") == 1
    assert adapter._conv.count() == 0


def test_local_nacks_carry_the_same_guards_as_every_other_nack_site(monkeypatch):
    # The guarded local NACK site: a live local handle and a sender the allowlist refuses.
    # (A chat- name that is NOT live is not a local NACK at all: R3, it stays a
    # conversation, which the conversation tests cover.)
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch, senders=())
    _a, b_handle = _open_two(monkeypatch, ctx, adapter)
    sender_path = "%s/%s/work-1" % (Zeta, LABEL)

    # no valid msg_id: never NACKed under an id the sender did not send
    _send(adapter, mod, Zeta, _frame(b_handle, "x"))
    _send(adapter, mod, Zeta, _frame(b_handle, None))
    assert _nacks(adapter) == []

    # no sender-checked session address to answer: no NACK that falls back to self
    _send(adapter, mod, Zeta, _frame(b_handle, "msg-noanswer-01", from_path="%s/%s" % (Zeta, LABEL)))
    _send(adapter, mod, Zeta, _frame(b_handle, "msg-noanswer-02", from_path=None))
    assert _nacks(adapter) == []

    # a NACK frame is never answered
    _send(adapter, mod, Zeta, _frame(b_handle, "msg-isnack-001", session_error="unknown_session"))
    assert _nacks(adapter) == []

    # a frame that may be NACKed is, once, through build_nack, to the sender's session only
    _send(adapter, mod, Zeta, _frame(b_handle, "msg-valid-00001"))
    nacks = _nacks(adapter)
    assert len(nacks) == 1
    assert nacks[0]["in_reply_to"] == "msg-valid-00001" and nacks[0]["to_path"] == sender_path
    assert nacks[0]["session_error"] == "unknown_session" and "from_path" not in nacks[0]

    # ... and only as often as the rate limiter allows
    for i in range(20):
        _send(adapter, mod, Zeta, _frame(b_handle, "msg-spray-%05d" % i))
    assert len(_nacks(adapter)) <= 11
    assert adapter._counters.get("local_nack_skipped", 0) >= 9
    assert ctx.injected == [] and adapter._conv.count() == 0
    print("CNT", adapter._counters)


def test_card_lists_the_open_local_handles(monkeypatch):
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch)
    a_handle, _b = _open_two(monkeypatch, ctx, adapter)
    card = _card_handles(adapter)
    assert card[0] == "main" and a_handle in card


def test_registry_is_bound_when_the_adapter_is_built_not_on_first_use(monkeypatch):
    # No tool call and no inbound frame before the chats open: the lifecycle hooks
    # must already be bound, or a chat opened at gateway start never gets a handle.
    ctx = HookCtx()
    mod, adapter, _state = _adapter(extra={"local_inbox": True, "host_label": LABEL}, ctx=ctx)
    monkeypatch.setattr(mod, "_active_adapter", lambda: adapter)
    assert {"on_session_open", "on_session_start", "on_session_finalize", "on_session_delete"} <= set(ctx.hooks)
    _key(monkeypatch, A_KEY)
    _fire(ctx, "on_session_open", session_id="sid-a")
    _key(monkeypatch, B_KEY)
    _fire(ctx, "on_session_open", session_id="sid-b")
    _key(monkeypatch, A_KEY)
    listed = mod.nats_chat_list_tool({})
    assert A_KEY not in listed and B_KEY not in listed  # session keys stay on this host
    assert adapter._local_inbox.chat(adapter.local_inbox_handle()).session_id == "sid-a"
    assert len([ln for ln in listed.splitlines() if ln.startswith("- chat-")]) == 2


def test_card_keeps_main_first_and_stays_within_the_schema_cap(monkeypatch):
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch)
    for i in range(40):
        _key(monkeypatch, "agent:main:local:dm:%04d" % i)
        _fire(ctx, "on_session_open")  # past the registry cap: no exception into the gateway
    handles = adapter._local_inbox.handles()
    assert len(handles) == 32  # the registry cap: the 33rd chat is simply not listed
    card = _card_handles(adapter)
    assert card[0] == "main" and len(card) == 32  # heartbeat.v1 maxItems
    assert set(card[1:]) < set(handles)  # the overflow is dropped from the card, main never


def test_a_gateway_refusal_is_reported_as_not_delivered(monkeypatch):
    # inject_message returning False is the gateway refusing the turn (no live session
    # under the key, injection not allowed). It is never reported as sent.
    ctx = HookCtx()
    ctx.accept = False
    mod, adapter, _state = _adapter(extra={"local_inbox": True, "host_label": LABEL}, ctx=ctx)
    monkeypatch.setattr(mod, "_active_adapter", lambda: adapter)
    _a, b = _open_two(monkeypatch, ctx, adapter)
    _key(monkeypatch, A_KEY)
    res = mod.nats_chat_send_tool({"to": b, "text": "hello B"})
    assert "Refused" in res and "Sent to" not in res
    assert len(ctx.injected) == 1 and ctx.injected[0]["session_key"] == B_KEY
    assert adapter._counters.get("local_delivery_refused") == 1
    assert not adapter._counters.get("local_delivered")


def test_a_closed_chat_is_removed_by_session_id_when_no_key_is_bound(monkeypatch):
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch)
    _key(monkeypatch, B_KEY)
    _fire(ctx, "on_session_open", session_id="sid-b")
    b = adapter.local_inbox_handle()
    _key(monkeypatch, None)  # the close hooks carry the session id, not a bound key
    _fire(ctx, "on_session_delete", session_id="sid-b")
    assert b not in adapter._local_inbox.handles()
    assert b not in _card_handles(adapter)
    _key(monkeypatch, A_KEY)
    _fire(ctx, "on_session_open", session_id="sid-a")
    res = mod.nats_chat_send_tool({"to": b, "text": "late"})
    assert "Refused" in res and "unknown_handle" in res and ctx.injected == []


def test_the_live_session_and_messaging_chats_never_get_a_handle(monkeypatch):
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch)
    box = adapter._local_inbox
    live = adapter._live_session_key
    assert live == LIVE_KEY

    # the open hook: a messaging surface, a messaging key namespace, and the live key itself
    _key(monkeypatch, LIVE_KEY)
    _fire(ctx, "on_session_open", session_id="sid-live", platform="telegram")
    assert box.handles() == []
    _key(monkeypatch, "agent:main:telegram:dm:aaaa")
    _fire(ctx, "on_session_open", session_id="sid-tg", platform="cli")
    assert box.handles() == []
    _key(monkeypatch, LIVE_KEY)
    _fire(ctx, "on_session_open", session_id="sid-live-2", platform="cli")
    assert box.handles() == []

    # a NATS conversation and an api-server session are messaging sources as well
    _key(monkeypatch, "agent:main:nats:dm:%s" % Zeta)
    _fire(ctx, "on_session_open", session_id="sid-nats", platform="cli")
    _key(monkeypatch, "agent:main:api_server:dm:aaaa")
    _fire(ctx, "on_session_open", session_id="sid-api", platform="cli")
    assert box.handles() == []

    # the tools only look a handle up: from any other session they refuse and mint nothing
    _key(monkeypatch, LIVE_KEY)
    assert adapter.local_inbox_handle() == ""
    # a handle that does not exist: refused as unknown, nothing minted, no fallback send
    sent = mod.nats_chat_send_tool({"to": "chat-00000000", "text": "x"})
    assert "nothing sent" in sent and "Sent to" not in sent
    assert "No open local chats" in mod.nats_chat_list_tool({})
    assert box.handles() == []
    assert _card_handles(adapter) == ["main"]

    # a local surface in the local namespace is the one thing that does get a handle
    _open_two(monkeypatch, ctx, adapter)
    assert len(box.handles()) == 2
    assert all(box.resolve(h) != live for h in box.handles())


def test_a_chat_with_no_handle_gets_one_on_its_first_turn(monkeypatch):
    # A chat that was already open before the registry existed has no handle. Core
    # fires on_session_start when it builds the prompt for a turn.
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch)
    box = adapter._local_inbox
    _key(monkeypatch, A_KEY)
    assert box.handle_for(A_KEY) == "" and box.handles() == []

    _fire(ctx, "on_session_start", session_id="sid-a", model="m", platform="cli")
    a = adapter.local_inbox_handle()
    assert a and box.handles() == [a]
    assert box.chat(a).session_id == "sid-a"  # known at mint, so a close removes it by id
    assert "(this chat)" in mod.nats_chat_list_tool({})

    # idempotent: the next turn of the same chat keeps the handle
    _fire(ctx, "on_session_start", session_id="sid-a", model="m", platform="cli")
    assert adapter.local_inbox_handle() == a and box.handles() == [a]

    # and it is a real sibling: another chat can send to it
    _key(monkeypatch, B_KEY)
    _fire(ctx, "on_session_start", session_id="sid-b")
    b = adapter.local_inbox_handle()
    assert b != a
    assert "Sent to %s" % a == mod.nats_chat_send_tool({"to": a, "text": "hello A"})[: len("Sent to %s" % a)]
    assert ctx.injected[-1]["session_key"] == A_KEY

    _key(monkeypatch, None)
    _fire(ctx, "on_session_finalize", session_id="sid-a")
    assert box.handles() == [b]  # closed by the session id the first-turn hook carried


def test_a_tool_call_from_a_local_chat_mints_once_and_keeps_the_handle(monkeypatch):
    # A chat whose first turn is already behind it calls a tool: the calling chat
    # gets its handle, once, and no later call changes it.
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch)
    box = adapter._local_inbox
    _key(monkeypatch, A_KEY)
    assert box.handle_for(A_KEY) == "" and box.handles() == []

    listed = mod.nats_chat_list_tool({}, session_id="sid-a")  # core passes session_id itself
    a = adapter.local_inbox_handle()
    assert a and box.handles() == [a] and "(this chat)" in listed
    assert box.chat(a).session_id == "sid-a"

    # a second list, a send, and the hook that may follow do not change the handle
    assert "(this chat)" in mod.nats_chat_list_tool({}, session_id="sid-a")
    _key(monkeypatch, B_KEY)
    _fire(ctx, "on_session_open", session_id="sid-b")
    b = adapter.local_inbox_handle()
    _key(monkeypatch, A_KEY)
    assert "Sent to %s from %s." % (b, _address(a)) == mod.nats_chat_send_tool(
        {"to": b, "text": "hello B"}, session_id="sid-a"
    )
    assert ctx.injected[-1]["session_key"] == B_KEY
    assert 'from="%s"' % _address(a) in ctx.injected[-1]["content"]  # the sender is A's own address
    _fire(ctx, "on_session_start", session_id="sid-a-late")
    assert box.handles() == sorted([a, b]) and box.handle_for(A_KEY) == a
    assert adapter.local_inbox_handle("another-id") == a  # an existing handle is never replaced


def test_no_key_bound_or_a_non_local_chat_never_gets_a_handle_from_either_path(monkeypatch):
    mod, adapter, ctx = _adapter_with_inbox(monkeypatch)
    box = adapter._local_inbox
    assert adapter._live_session_key == LIVE_KEY

    def nothing(label):
        assert box.handles() == [], label

    # the live Telegram session: first-turn hook, both tools
    _key(monkeypatch, LIVE_KEY)
    _fire(ctx, "on_session_start", session_id="sid-live")
    mod.nats_chat_list_tool({}, session_id="sid-live")
    mod.nats_chat_send_tool({"to": "chat-00000000", "text": "x"}, session_id="sid-live")
    nothing("live session")

    # a messaging-source session (its key is in its own platform's namespace)
    for ns in ("telegram", "discord"):
        _key(monkeypatch, "agent:main:%s:dm:aaaa" % ns)
        _fire(ctx, "on_session_start", session_id="sid-%s" % ns)
        assert adapter.local_inbox_handle("sid-%s" % ns) == ""
        mod.nats_chat_list_tool({}, session_id="sid-%s" % ns)
        assert "nothing sent" in mod.nats_chat_send_tool({"to": "chat-00000000", "text": "x"})
        nothing(ns)

    # no key bound at all: a session id on its own never borrows another chat's key
    _key(monkeypatch, None)
    _fire(ctx, "on_session_start", session_id="sid-nowhere")
    assert adapter.local_inbox_handle("sid-nowhere") == ""
    assert box.handles() == [] and _card_handles(adapter) == ["main"]
