"""Counter and config names match the TypeScript plugin `inbound-guard.ts`.
The secret fixtures are built by the vendored rule's own `token()`, never a
stored literal.
"""

import asyncio
import json
import logging

import pytest
from redact_helpers import R, stub_reference
from test_delivery import SELF, FakeCtx, _adapter, _deliver
from test_nats_ask import PEER, WIRE_ID, Nc, _ask, _inbound, _wait_published

import inbound_guard as G
from outbound_redact import OutboundRedactor, RedactorUnavailable

SECRET = R.token("vault_kv_token")
DM = "agents.bot-zeta.dm.pegasus.review"


def _red():
    return OutboundRedactor(scrubber=stub_reference)


# --- pure: the detector ---------------------------------------------------------


def test_secret_shaped_text_is_detected_with_the_outbound_rule_set():
    red = _red()
    assert red.redact(f"x {SECRET}")[1] > 0  # the same rules the outbound path uses
    assert G.note_inbound_secret_shape(red, f"deploy with {SECRET} now") is True


def test_clean_empty_and_non_text_count_nothing():
    red = _red()
    assert G.note_inbound_secret_shape(red, "the build is green") is False
    assert G.note_inbound_secret_shape(red, "") is False
    assert G.note_inbound_secret_shape(red, None) is False
    assert G.note_inbound_secret_shape(red, 42) is False


def test_no_redactor_or_a_raising_redactor_counts_nothing_and_never_raises():
    class Boom:
        def redact(self, text):
            raise RuntimeError("diverged")

    assert G.note_inbound_secret_shape(None, SECRET) is False
    assert G.note_inbound_secret_shape(Boom(), SECRET) is False


def test_oversize_text_is_scanned_up_to_the_cap_only():
    red = _red()
    assert G.note_inbound_secret_shape(red, SECRET + " " + "b" * (G.SCAN_MAX_CHARS * 2)) is True
    assert G.note_inbound_secret_shape(red, "b " * G.SCAN_MAX_CHARS + SECRET) is False  # documented lower bound


def test_detector_returns_a_bool_never_the_value():
    out = G.note_inbound_secret_shape(_red(), f"x {SECRET}")
    assert out is True and SECRET not in repr(out)


# --- pure: config + limiter ----------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [None, {}, [], "x", 5, True, {"per_peer_per_min": 0}, {"per_peer_per_min": -1}, {"per_peer_per_min": 1.5},
     {"per_peer_per_min": "3"}, {"per_peer_per_min": True}, {"per_peer_per_min": float("nan")}],
)  # fmt: skip
def test_absent_or_malformed_config_means_off(raw):
    assert G.parse_outbound_rate_limit(raw) is None
    assert G.make_outbound_rate_limiter(raw) is None


def test_positive_integer_enables_it():
    assert G.parse_outbound_rate_limit({"per_peer_per_min": 3}) == 3
    assert G.make_outbound_rate_limiter({"per_peer_per_min": 3}).per_peer_per_min == 3


def test_limiter_allows_n_then_refuses_with_a_retry_hint():
    lim = G.OutboundRateLimiter(2)
    assert lim.try_consume("nova", 1.0) is None
    assert lim.try_consume("nova", 2.0) is None
    assert lim.try_consume("nova", 3.0) == 58


def test_refused_attempts_do_not_consume_budget():
    lim = G.OutboundRateLimiter(2)
    lim.try_consume("nova", 0.0)
    lim.try_consume("nova", 0.0)
    assert all(lim.try_consume("nova", 1.0) is not None for _ in range(10))
    assert lim.try_consume("nova", 60.0) is None
    assert lim.try_consume("nova", 60.1) is None
    assert lim.try_consume("nova", 60.2) is not None


def test_window_slides():
    lim = G.OutboundRateLimiter(2)
    lim.try_consume("nova", 0.0)
    lim.try_consume("nova", 30.0)
    assert lim.try_consume("nova", 59.9) is not None
    assert lim.try_consume("nova", 60.0) is None
    assert lim.try_consume("nova", 60.1) is not None


def test_budgets_are_per_recipient():
    lim = G.OutboundRateLimiter(1)
    assert lim.try_consume("nova", 0.0) is None
    assert lim.try_consume("nova", 1.0) is not None
    assert lim.try_consume("mira", 1.0) is None


def test_tracked_peers_are_bounded():
    lim = G.OutboundRateLimiter(1)
    for i in range(G.MAX_PEERS * 3):
        lim.try_consume(f"p{i}", 0.0)
    assert len(lim._sent) == G.MAX_PEERS
    assert lim.try_consume(f"p{G.MAX_PEERS * 3 - 1}", 1.0) is not None  # newest still limited
    assert lim.try_consume("p0", 1.0) is None  # evicted: starts fresh


def test_refusal_text_names_the_counter_and_peer_only():
    t = G.rate_limit_refusal("nova", 2, 41)
    assert "outbound_rate_limited" in t and "nova" in t and "nothing was sent" in t


# --- adapter: inbound counting ------------------------------------------------------------


def _ready(extra=None, ctx=None):
    mod, adapter, state = _adapter(extra=extra, ctx=ctx)
    adapter._redactor = _red()
    return mod, adapter


def test_live_dm_with_a_secret_is_counted_and_injected_unchanged(caplog):
    ctx = FakeCtx()
    mod, adapter = _ready(ctx=ctx)
    with caplog.at_level(logging.DEBUG):
        _deliver(adapter, mod, DM, {"text": f"use {SECRET} please", "id": "m-1"})
    assert adapter._counters["secret_shaped_inbound"] == 1
    assert len(ctx.injected) == 1
    assert SECRET in ctx.injected[0]["content"]  # delivered byte-for-byte, never rewritten
    assert "[REDACTED" not in ctx.injected[0]["content"] and "***" not in ctx.injected[0]["content"]
    assert SECRET not in caplog.text and SECRET[:12] not in caplog.text


def test_clean_message_leaves_the_counter_absent():
    mod, adapter = _ready()
    _deliver(adapter, mod, DM, {"text": "hello there", "id": "m-1"})
    assert "secret_shaped_inbound" not in adapter._counters


def test_session_dispatch_counts_and_event_text_is_unchanged(caplog):
    ctx = FakeCtx(accept=False)  # live refused -> session fallback
    mod, adapter = _ready(ctx=ctx)
    with caplog.at_level(logging.DEBUG):
        _deliver(adapter, mod, DM, {"text": f"token {SECRET}", "id": "m-2"})
    assert len(adapter.handled_events) == 1
    assert SECRET in adapter.handled_events[0].text
    # live refused then dispatched: ONE message, ONE count
    assert adapter._counters["secret_shaped_inbound"] == 1
    assert SECRET not in caplog.text


def test_broadcast_digest_is_counted_once():
    mod, adapter = _ready()
    _deliver(adapter, mod, "agents.cygnus.broadcast.fleet-notice", {"text": f"fyi {SECRET}"})
    assert adapter._counters["secret_shaped_inbound"] == 1
    assert SECRET in json.dumps(adapter._digest.items)  # stored unchanged


def test_dropped_route_is_not_counted():
    mod, adapter = _ready()
    _deliver(adapter, mod, "alerts.firing", {"text": f"leaked {SECRET}"})
    assert "secret_shaped_inbound" not in adapter._counters


def test_meta_gets_no_new_key_from_counting():
    ctx = FakeCtx()
    mod, adapter = _ready(ctx=ctx)
    _deliver(adapter, mod, DM, {"text": f"use {SECRET}", "id": "m-1"})
    clean_ctx = FakeCtx()
    mod2, adapter2 = _ready(ctx=clean_ctx)
    _deliver(adapter2, mod2, DM, {"text": "use nothing", "id": "m-1"})

    def keys(content):
        head = content.split("\n", 1)[0]
        return sorted(a.split("=")[0] for a in head.replace("<nats-message ", "").rstrip(">").split(" ") if "=" in a)

    assert keys(ctx.injected[0]["content"]) == keys(clean_ctx.injected[0]["content"])


def test_a_failing_redactor_never_blocks_delivery():
    class Boom:
        def redact(self, text):
            raise RuntimeError("down")

    ctx = FakeCtx()
    mod, adapter = _ready(ctx=ctx)
    adapter._redactor = Boom()
    _deliver(adapter, mod, DM, {"text": f"x {SECRET}", "id": "m-1"})
    assert len(ctx.injected) == 1 and "secret_shaped_inbound" not in adapter._counters


# --- adapter: outbound rate limit ----------------------------------------------------------------


def _send_dm(adapter, peer, n):
    return asyncio.run(adapter.publish_dm(peer, f"msg {n}", msg_id=f"msg-{n:08d}", context_id="ctx-fixed"))


def test_publish_dm_refuses_over_the_limit_and_counts():
    mod, adapter = _ready(extra={"outbound_rate_limit": {"per_peer_per_min": 2}})
    _send_dm(adapter, "lyra", 1)
    _send_dm(adapter, "lyra", 2)
    with pytest.raises(RuntimeError, match="outbound_rate_limited"):
        _send_dm(adapter, "lyra", 3)
    assert len(adapter._nc.published) == 2  # the refused one went nowhere
    assert adapter._counters["outbound_rate_limited"] == 1
    _send_dm(adapter, "mira", 4)  # another recipient has its own budget
    assert len(adapter._nc.published) == 3


def test_send_refuses_over_the_limit_without_retry():
    mod, adapter = _ready(extra={"outbound_rate_limit": {"per_peer_per_min": 1}})
    assert asyncio.run(adapter.send("lyra", "one")).success is True
    res = asyncio.run(adapter.send("lyra", "two"))
    assert res.success is False and res.retryable is False
    assert "outbound_rate_limited" in res.error
    assert res.raw_response == {"refusal": "outbound_rate_limited"}
    assert adapter._send_retry_is_final(res) is True  # Hermes must not retry it
    assert len(adapter._nc.published) == 1
    assert adapter._counters["outbound_rate_limited"] == 1


def _wire(adapter):
    out = []
    for subject, payload in adapter._nc.published:
        # ts is the clock; send() mints its own random id (publish_dm gets a fixed one)
        skip = ("ts", "timestamp") + (("id", "msg_id") if subject.endswith(".reply") else ())
        out.append((subject, {k: v for k, v in payload.items() if k not in skip}))
    return out


@pytest.mark.parametrize("extra", [{}, {"outbound_rate_limit": {"per_peer_per_min": 0}}, {"outbound_rate_limit": "x"}])
def test_disabled_is_byte_identical_and_never_limits(extra):
    mod, base = _ready()
    mod, adapter = _ready(extra=extra)
    mod, generous = _ready(extra={"outbound_rate_limit": {"per_peer_per_min": 500}})
    assert base._outbound_limiter is None and adapter._outbound_limiter is None
    for a in (base, adapter, generous):
        for n in range(1, 41):
            _send_dm(a, "lyra", n)
        asyncio.run(a.send("lyra", "reply text"))
    assert len(adapter._nc.published) == 41
    assert _wire(adapter) == _wire(base) == _wire(generous)
    assert "outbound_rate_limited" not in adapter._counters and "outbound_rate_limited" not in base._counters


def test_status_exposes_both_counters_in_the_existing_counters_block():
    mod, adapter = _ready(extra={"outbound_rate_limit": {"per_peer_per_min": 1}})
    _deliver(adapter, mod, DM, {"text": f"x {SECRET}"})
    _send_dm(adapter, "lyra", 1)
    with pytest.raises(RuntimeError):
        _send_dm(adapter, "lyra", 2)
    counters = adapter._counters
    assert counters["secret_shaped_inbound"] == 1 and counters["outbound_rate_limited"] == 1
    assert SELF  # fixture sanity


def test_digest_message_is_counted_once_across_enqueue_and_flush():
    ctx = FakeCtx()
    mod, adapter = _ready(ctx=ctx)
    _deliver(adapter, mod, "agents.cygnus.broadcast.fleet-notice", {"text": f"fyi {SECRET}"})
    _deliver(adapter, mod, "agents.lyra.broadcast.status", {"text": "clean one"})
    assert asyncio.run(adapter._flush_digest()) is True  # inject_message succeeds
    assert len(ctx.injected) == 1 and SECRET in ctx.injected[0]["content"]
    assert adapter._counters["secret_shaped_inbound"] == 1  # 1 secret-shaped message, not 2


def test_requeued_digest_is_not_recounted_on_a_later_flush():
    ctx = FakeCtx(accept=False)
    mod, adapter = _ready(ctx=ctx)
    _deliver(adapter, mod, "agents.cygnus.broadcast.fleet-notice", {"text": f"fyi {SECRET}"})
    assert asyncio.run(adapter._flush_digest()) is False  # refused, requeued
    ctx.accept = True
    assert asyncio.run(adapter._flush_digest()) is True
    assert adapter._counters["secret_shaped_inbound"] == 1


def test_reply_consumed_by_a_waiting_ask_is_counted_once():
    mod, adapter = _ready()
    adapter._nc = Nc()

    async def run():
        t = _ask(adapter, "q")
        await _wait_published(adapter)
        body = adapter._nc.published[0][1]
        assert WIRE_ID.fullmatch(body["msg_id"])
        await _inbound(mod, adapter, PEER, {"text": f"key {SECRET}", "in_reply_to": body["msg_id"]})
        return await t

    res = asyncio.run(run())
    assert res["outcome"] == "reply" and SECRET in res["text"]  # unchanged
    assert adapter._counters["secret_shaped_inbound"] == 1
    assert adapter.handled_events == []  # it never reached a dispatch point


def test_clean_ask_reply_is_not_counted():
    mod, adapter = _ready()
    adapter._nc = Nc()

    async def run():
        t = _ask(adapter, "q")
        await _wait_published(adapter)
        await _inbound(mod, adapter, PEER, {"text": "4", "in_reply_to": adapter._nc.published[0][1]["msg_id"]})
        return await t

    asyncio.run(run())
    assert "secret_shaped_inbound" not in adapter._counters


def test_send_refused_by_the_redactor_does_not_spend_a_rate_limit_slot():
    mod, adapter = _ready(extra={"outbound_rate_limit": {"per_peer_per_min": 1}})
    good = adapter._redactor

    class Down:
        def redact(self, text):
            raise RedactorUnavailable("down")

    adapter._redactor = Down()
    res = asyncio.run(adapter.send("lyra", "secret-ish text"))
    assert adapter._counters["redactor_unavailable"] == 1
    assert res.success is False  # only the fixed withheld notice was involved
    adapter._redactor = good
    ok = asyncio.run(adapter.send("lyra", "now a clean one"))
    assert ok.success is True  # the redactor refusal did not use the one slot
    assert "outbound_rate_limited" not in adapter._counters
