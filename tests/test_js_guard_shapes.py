"""The forged-frame guard also knows the longer JetStream ack shapes and scheduled messages."""

from __future__ import annotations

import json

import pytest

from js_guard import jetstream_reflection

ERROR = {"code": 400, "err_code": 10071, "description": "wrong last sequence: 3"}


@pytest.mark.parametrize(
    "ack",
    [
        {"stream": "s", "seq": 4, "batch": "b1", "count": 2},
        {"stream": "s", "seq": 4, "val": "17"},
        {"stream": "s", "seq": 4, "domain": "hub", "batch": "b1", "count": 2, "val": "17"},
        {"error": ERROR},
        {"type": "", "error": ERROR},
    ],
)
def test_every_ack_shape_is_refused(ack):
    assert jetstream_reflection(json.dumps(ack).encode(), []) == "js_puback"


@pytest.mark.parametrize("header", ["Nats-Schedule", "Nats-Schedule-TTL", "Nats-Schedule-Target", "Nats-Scheduler"])
def test_a_scheduled_message_is_refused(header):
    assert jetstream_reflection(b'{"text":"hi"}', [header]) == "js_stored_message"


@pytest.mark.parametrize(
    "frame",
    [
        {"text": "count me in", "from": "atlas", "count": 2},
        {"error": "disk full", "from": "atlas"},
        {"error": "disk full"},
        {"error": {"message": "disk full"}},
        {"text": "the seq of events", "stream": "video", "from": "atlas"},
        {"batch": "b1", "count": 2},
    ],
)
def test_peer_frames_with_similar_words_still_pass(frame):
    assert jetstream_reflection(json.dumps(frame).encode(), ["encrypted"]) is None


@pytest.mark.parametrize("headers", [["Status"], ["Status", "Description"], ["status"]])
@pytest.mark.parametrize("payload", [b"", b'{"text":"hi"}'])
def test_a_server_status_frame_is_refused(payload, headers):
    assert jetstream_reflection(payload, headers) == "js_stored_message"


@pytest.mark.parametrize("header", ["F2-Status", "X-Status", "Status-Text"])
def test_a_header_that_only_contains_the_word_passes(header):
    assert jetstream_reflection(b'{"text":"hi"}', [header]) is None
