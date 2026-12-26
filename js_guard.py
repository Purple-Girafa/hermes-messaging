"""The always-on guard against frames JetStream publishes on somebody else's behalf.

Required by ``adapter.py``, whatever else is installed: it is not part of file transfer,
although ``object_files`` uses it too.
"""

from __future__ import annotations

import json
from typing import Any, Optional

#: Headers JetStream adds to a stored message it hands back (direct get, republish,
#: consumer delivery) or that only a JetStream publish carries (and a consumer then
#: re-delivers with the stored payload). No peer DM sets any of them.
_JS_STORED_HEADERS = frozenset(
    {
        "nats-stream",
        "nats-sequence",
        "nats-subject",
        "nats-time-stamp",
        "nats-last-sequence",
        "nats-num-pending",
        "nats-pending-messages",
        "status",  # a server status frame (100, 404, 408, ...), often with no body
        "nats-pending-bytes",
        "nats-msg-id",
        "nats-rollup",
        "nats-ttl",
        "nats-marker-reason",
        "nats-msg-size",
    }
)


def jetstream_reflection(payload: bytes, header_names: Any, reply: Optional[str] = None) -> Optional[str]:
    """Always-on guard (independent of ``files.object_store``): a frame JetStream
    produced on a reply subject someone else chose. Any holder of a JetStream API
    grant can make the server publish an API response, or (with DIRECT.GET or a
    consumer, which static users with $JS.API.> still hold) a raw stored message,
    onto agents.<other>.dm.<us>.*. Real peer traffic never carries these headers
    or an ``io.nats.jetstream.`` type, so dropping them changes nothing for
    legitimate frames."""
    # A consumer delivery (push or pull) carries a ``$JS.ACK.`` reply subject; no
    # JetStream-originated reply subject ever belongs on peer traffic.
    if isinstance(reply, str) and reply.startswith("$JS."):
        return "js_consumer_delivery"
    for h in header_names or ():
        k = str(h).lower()
        # nats-schedule*: a scheduled message is published by the server, later, on our subject.
        if k in _JS_STORED_HEADERS or k.startswith(("nats-expected-", "nats-schedule")):
            return "js_stored_message"
    if all(mark not in payload for mark in (b"io.nats.jetstream.", b'"stream"', b'"seq"', b'"error"')):
        return None
    try:
        j = json.loads(payload)
    except RecursionError:
        # Hostile nesting (e.g. 200k '['): never a peer frame; drop and count.
        return "js_unparseable"
    except ValueError:
        return None
    if isinstance(j, dict) and isinstance(j.get("type"), str) and j["type"].startswith("io.nats.jetstream."):
        return "js_api_response"
    # A PubAck carries no ``type``: ``{"stream":"<any>","seq":N}`` (plus ``domain``,
    # ``duplicate``). Any static user with a $KV.>/$JS publish grant can aim one at a
    # DM subject, whatever the stream: only the shape decides.
    if isinstance(j, dict) and j and set(j) <= _PUBACK_KEYS and ("stream" in j or "seq" in j):
        return "js_puback"
    # An ack that carries only the error (no stream, no seq): the API's error object,
    # which a peer frame never is on its own.
    if isinstance(j, dict) and set(j) <= {"error", "type"} and not j.get("type"):
        error = j.get("error")
        if isinstance(error, dict) and ("err_code" in error or "code" in error):
            return "js_puback"
    return None


# "error": an error-shaped PubAck ({"error": {...}, "stream": ..., "seq": 0}) a bot
# can provoke with a Nats-Expected-* header is a reflection too.
# batch/count (an atomic batch) and val (a counter) are ack fields too.
_PUBACK_KEYS = frozenset({"stream", "seq", "domain", "duplicate", "error", "batch", "count", "val"})
