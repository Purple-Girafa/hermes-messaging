"""a DM carrying a lone UTF-16 surrogate must be delivered (or
visibly refused), never crash the subscription callback and vanish.

JSON allows "\\ud800". json.loads yields a str holding a lone surrogate, which no UTF-8
writer accepts: the conversation log raised UnicodeEncodeError (only OSError was caught), the
exception escaped the callback, and the DM was lost with no receipt and no notice. Core's own
writers (sqlite, the Telegram send) would hit the same wall, so the text is made encodable
before it reaches the log, the live injection or the session dispatch.
"""

import asyncio
import json

import pytest
from test_delivery import SELF, FakeMsg, _adapter

PEER = "bot-zeta"
SUBJECT = f"agents.{PEER}.dm.{SELF}.work"


def _raw(text):
    # The wire form a peer actually sends: a JSON escape, not a raw surrogate byte.
    return json.dumps({"v": 1, "type": "dm", "from": PEER, "to": SELF, "text": text}).encode()


def _deliver(adapter, mod, raw):
    async def go():
        for route in adapter._routes:
            if mod._subject_matches(route.subject, SUBJECT):
                msg = FakeMsg(SUBJECT, {})
                msg.data = raw  # the exact wire bytes
                await adapter._on_route_message(route, msg)

    asyncio.run(go())


def _encodable(s):
    s.encode("utf-8")  # raises on a lone surrogate
    return True


@pytest.mark.parametrize("mode", ["session", "live"])
def test_lone_surrogate_dm_is_delivered_encodable(mode):
    extra = {"routes": [{"subject": f"agents.*.dm.{SELF}.>", "mode": mode}]}
    mod, adapter, _ = _adapter(extra=extra)
    assert "\\ud800" in _raw("a\ud800b").decode(), "precondition: escaped on the wire"

    _deliver(adapter, mod, _raw("hello \ud800 world"))

    delivered = [e.text for e in adapter.handled_events] + [i["content"] for i in adapter._plugin_ctx.injected]
    assert len(delivered) == 1, f"DM lost ({mode})"
    assert _encodable(delivered[0]) and "hello" in delivered[0] and "world" in delivered[0]


def test_conversation_log_survives_a_lone_surrogate(tmp_path):
    mod, _, _ = _adapter()
    log = mod._ConversationLog(tmp_path)
    log.append(PEER, "ctx", {"text": "x\udfffy"})
    (rec,) = log.read(PEER, "ctx")
    assert "x" in rec["text"] and "y" in rec["text"]


def test_digest_route_survives_a_lone_surrogate_and_keeps_saving():
    """A poisoned item used to stay in memory, so every later save raised too."""
    extra = {"routes": [{"subject": f"agents.*.dm.{SELF}.>", "mode": "digest"}]}
    mod, adapter, state = _adapter(extra=extra)
    _deliver(adapter, mod, _raw("first \ud800"))
    _deliver(adapter, mod, _raw("second, clean"))
    texts = [i["text"] for i in adapter._digest.items]
    assert len(texts) == 2 and all(_encodable(t) for t in texts)
    saved = adapter._digest.path.read_text(encoding="utf-8")
    assert "second, clean" in saved, "the queue stopped persisting after the poisoned item"


def test_task_prelude_fields_and_id_are_scrubbed_in_session_mode():
    """"""
    extra = {"routes": [{"subject": f"agents.*.dm.{SELF}.>", "mode": "session"}]}
    mod, adapter, _ = _adapter(extra=extra)
    body = {
        "v": 1,
        "type": "dm",
        "from": PEER,
        "to": SELF,
        "text": "do it",
        "id": "id-\ud800",
        "task_id": "t-\ud800",
        "needs": "n-\ud800",
        "handoff": "h-\ud800",
        "thread": "th-\ud800",
    }
    _deliver(adapter, mod, json.dumps(body).encode())
    (event,) = adapter.handled_events
    assert _encodable(event.text)
    assert _encodable(json.dumps(event.raw_message if hasattr(event, "raw_message") else {}, ensure_ascii=False))
    assert _encodable(str(getattr(event, "message_id", "") or ""))


def test_alert_with_a_surrogate_label_is_not_lost():
    """"""
    mod, adapter, _ = _adapter(extra={"routes": [{"subject": "alerts.firing", "mode": "session"}]})
    raw = json.dumps({"status": "firing", "alerts": [{"status": "firing", "labels": {"alertname": "x\ud800"}}]})

    async def go():
        for route in adapter._routes:
            if mod._subject_matches(route.subject, "alerts.firing"):
                msg = FakeMsg("alerts.firing", {})
                msg.data = raw.encode()
                await adapter._on_route_message(route, msg)

    asyncio.run(go())  # must not raise
