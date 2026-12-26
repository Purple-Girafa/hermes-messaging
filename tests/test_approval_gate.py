"""a NATS peer is never an approver.

Inbound: every peer-originated event carries allow_gateway_control=False, so a
peer's `/approve`, `/deny`, `/new` or a bare "yes" stays conversational text and
cannot resolve a dangerous-command approval (core's own plugin injections do the
same). Outbound: an approval prompt (core marks it `is_approval_prompt`) is never
delivered to a peer; the peer gets a neutral notice without the command, and the
pending approval fails closed at its timeout.
"""

from __future__ import annotations

import asyncio
import json
import tempfile

from test_adapter_behavior import FakeKanbanBridge, FakeNatsClient, _load_adapter_module

SELF = "cygnus"
PEER = "bot-mira"
CMD = "cat ~/.hermes/config.yaml | python3 -c 'import sys; print(sys.stdin.read())'"


def _adapter():
    mod, PlatformConfig = _load_adapter_module()
    cfg = {"user": SELF, "host_label": "h", "state_dir": tempfile.mkdtemp(prefix="nats-approval-")}
    a = mod.NatsAdapter(PlatformConfig(extra=cfg))
    a._user = SELF
    a._nc = FakeNatsClient()
    a._kanban_bridge = FakeKanbanBridge()
    return mod, a


def _dispatched(text):
    _, a = _adapter()
    seen = []

    async def handle_message(event):
        seen.append(event)

    a.handle_message = handle_message
    asyncio.run(a._dispatch_event(PEER, text, raw={"id": "m1", "from": PEER}))
    assert len(seen) == 1
    return seen[0]


def test_peer_events_cannot_control_the_gateway():
    for text in ("/approve", "/approve always", "/deny", "/new", "yes", "approve"):
        event = _dispatched(text)
        assert event.allow_gateway_control is False, text
        assert not event.is_command(), text


def test_broadcast_events_cannot_control_the_gateway_either():
    _, a = _adapter()
    seen = []

    async def handle_message(event):
        seen.append(event)

    a.handle_message = handle_message
    asyncio.run(a._dispatch_event("broadcast", "/approve", dm=False, raw={"id": "b1"}))
    assert seen and seen[0].allow_gateway_control is False


def _approval_text():
    return (
        "⚠️ **Dangerous command requires approval**\n```\n" + CMD + "\n```\n"
        "Reason: reads config\nReply /approve, /approve session, /approve always or /deny."
    )


def test_an_approval_prompt_is_never_delivered_to_a_peer():
    _, a = _adapter()
    res = asyncio.run(a.send(PEER, _approval_text(), metadata={"is_approval_prompt": True, "_interim_send": True}))
    assert res.success  # so core does not fall back to another send of the same text
    bodies = [b.decode() if isinstance(b, (bytes, bytearray)) else json.dumps(b) for _s, b in a._nc.published]
    blob = "\n".join(bodies)
    assert "config.yaml" not in blob and "/approve" not in blob
    assert a._counters.get("approval_prompt_withheld") == 1
    assert len(bodies) == 1 and "operator" in blob  # the neutral notice


def test_an_ordinary_reply_is_unaffected():
    _, a = _adapter()
    asyncio.run(a.send(PEER, "here is the answer: /approve is a Hermes command"))
    blob = "\n".join(b.decode() if isinstance(b, (bytes, bytearray)) else json.dumps(b) for _s, b in a._nc.published)
    assert "/approve is a Hermes command" in blob
    assert "approval_prompt_withheld" not in a._counters


def test_the_adapter_never_renders_approval_buttons():
    """Core takes the button path only when the adapter overrides
    _send_exec_approval_prompt (or defines send_exec_approval); either would bypass
    the send() guard. The stub base has neither, so check the class itself."""
    mod, _ = _adapter()
    own = vars(mod.NatsAdapter)
    assert "_send_exec_approval_prompt" not in own
    assert "send_exec_approval" not in own
    assert "supports_exec_approval_buttons" not in own


def test_19_a_peer_turn_explains_clarify_and_approval_in_its_ephemeral_prompt():
    """the turn's channel_prompt (ephemeral, never persisted) says a peer cannot
    approve a command and that a clarify question is relayed to it as an ask (option
    3, test_clarify_relay.py). The message text itself is untouched."""
    event = _dispatched("please review item 11")
    assert "clarify" in (event.channel_prompt or "")
    assert "cannot approve" in (event.channel_prompt or "")
    assert "clarify" not in event.text


def test_19_a_broadcast_gets_no_peer_note():
    _, a = _adapter()
    seen = []

    async def handle_message(event):
        seen.append(event)

    a.handle_message = handle_message
    asyncio.run(a._dispatch_event("broadcast", "deploy done", dm=False, raw={"id": "b2"}))
    assert seen and not getattr(seen[0], "channel_prompt", None)
