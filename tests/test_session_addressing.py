"""Session addressing, step 6 (the docs/session-messaging.md).

Hermes is single-process: one instance, handle `main`, no hub_id. With an
operator-set `host_label` its address is `<agent>/<label>/main` and its host
address `<agent>/<label>`. These tests pin rule 0 as Hermes runs it, the sender
check on every DM, the NACK guard and its rate limit, the label gate on the
card, outbound `from_path` stamping, the refusal of caller-supplied path fields
(also inside JSON-string text) and the strict, single parse of inbound frames.
"""

from __future__ import annotations

import asyncio
import json
import tempfile
import threading
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from test_adapter_behavior import FakeKanbanBridge, FakeNatsClient, _load_adapter_module

import session_messaging as SM

SELF = "pegasus"
LABEL = "zeta"
PEER = "bot-zeta"
PEER_SESSION = f"{PEER}/zeta/messaging"
MY_SESSION = f"{SELF}/{LABEL}/main"
MY_HOST = f"{SELF}/{LABEL}"
DM_SUBJECT = f"agents.{PEER}.dm.{SELF}.session"

SCHEMA_DIR = Path(__file__).parent / "schemas" / "nats"


def _validator(name: str) -> Draft202012Validator:
    registry = Registry()
    for f in SCHEMA_DIR.glob("*.json"):
        s = json.loads(f.read_text())
        registry = registry.with_resource(uri=s["$id"], resource=Resource.from_contents(s))
    return Draft202012Validator(json.loads((SCHEMA_DIR / name).read_text()), registry=registry)


class RawMsg:
    def __init__(self, subject, data: bytes, reply=""):
        self.subject = subject
        self.data = data
        self.reply = reply
        self.headers = None


def _adapter(label=LABEL, extra=None, monkeypatch=None):
    mod, PlatformConfig = _load_adapter_module()
    cfg = {"user": SELF, "state_dir": tempfile.mkdtemp(prefix="nats-session-")}
    if label is not None:
        cfg["host_label"] = label
    cfg.update(extra or {})
    a = mod.NatsAdapter(PlatformConfig(extra=cfg))
    a._user = SELF
    a._nc = FakeNatsClient()
    a._kanban_bridge = FakeKanbanBridge()
    return mod, a


def _frame(**kw):
    body = {"v": 1, "type": "dm", "ts": "2026-11-11T04:00:00Z", "from": PEER, "to": SELF, "text": "hello"}
    body["msg_id"] = "msg-zeta-6f1c2a9b4d3e5f706f1c2a9b4d3e5f70"
    body.update(kw)
    return {k: v for k, v in body.items() if v is not None}


def _deliver(a, body, subject=DM_SUBJECT):
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    asyncio.run(a._on_message(RawMsg(subject, data)))


def _nacks(a):
    return [(s, b) for s, b in a._nc.published if isinstance(b, dict) and "session_error" in b]


# ---------- address grammar + host label -------------------------------------------


@pytest.mark.parametrize(
    "raw,want",
    [
        ("a/zeta/main", ("a", "zeta", "main")),
        ("bot-zeta/zeta", ("bot-zeta", "zeta", None)),
        ("A_b-9/h-1/s-2", ("A_b-9", "h-1", "s-2")),
    ],
)
def test_parse_address_accepts_two_and_three_segments(raw, want):
    a = SM.parse_address(raw)
    assert (a.agent, a.host, a.session) == want


@pytest.mark.parametrize(
    "raw",
    [
        "a",
        "a/b/c/d",
        "a/Zeta/main",
        "a/zeta.example/main",
        "a/192.0.2.1",
        "a/_/main",
        "a/zeta/Main",
        "a/zeta/main\n",
        "a/zeta\n",
        "a/" + "h" * 17,
        "a.b/zeta",
        "",
        None,
        5,
        ["a/zeta"],
    ],
)
def test_parse_address_rejects_everything_else(raw):
    assert SM.parse_address(raw) is None


def test_host_label_from_config_env_overrides_and_empty_env_means_unset():
    assert SM.parse_host_label("zeta", None) == ("zeta", None)
    assert SM.parse_host_label("zeta", "laptop") == ("laptop", None)
    assert SM.parse_host_label("zeta", "") == ("zeta", None)
    assert SM.parse_host_label(None, None) == (None, None)


@pytest.mark.parametrize("bad", ["Zeta", "zeta.invalid", "192.0.2.1", "_", "-x", "x" * 17, 13, "zeta\n"])
def test_invalid_host_label_runs_unlabelled_with_an_escaped_warning(bad):
    label, warning = SM.parse_host_label(bad, None)
    assert label is None
    assert warning and "\n" not in warning and "invalid" in warning


# ---------- rule 0 --------------------------------------------------------------------


@pytest.mark.parametrize(
    "to_path,want",
    [
        (MY_SESSION, ("session", "main")),
        (MY_HOST, ("host", None)),
        (f"{SELF}/{LABEL}/other", ("missing", "other")),
        (f"{SELF}/laptop/main", ("drop", "session_other_host")),
        (f"{SELF}/laptop", ("drop", "session_other_host")),
        (f"cygnus/{LABEL}/main", ("drop", "session_wrong_agent")),
        ("not an address", ("drop", "session_bad_address")),
        (None, ("drop", "session_bad_address")),
    ],
)
def test_rule0_for_a_single_process_agent(to_path, want):
    assert SM.rule0(to_path, self_user=SELF, label=LABEL) == want


def test_rule0_without_a_label_drops_every_path():
    assert SM.rule0(MY_SESSION, self_user=SELF, label=None) == ("drop", "session_unlabelled_drop")
    assert SM.rule0(MY_HOST, self_user=SELF, label=None) == ("drop", "session_unlabelled_drop")


# ---------- sender check ---------------------------------------------------------------


def test_sender_check_passes_a_matching_or_absent_from_path():
    assert SM.sender_check(PEER, {"text": "x"}) == ("pass", {"text": "x"}, None, False)
    body = {"text": "x", "from_path": PEER_SESSION}
    assert SM.sender_check(PEER, body) == ("pass", body, PEER_SESSION, False)


@pytest.mark.parametrize("forged", ["mira/mac/main", "mira/mac", "garbage", 7, f"{PEER}/Zeta"])
def test_sender_check_strips_a_mismatch_on_an_ordinary_dm(forged):
    action, body, fp, stripped = SM.sender_check(PEER, {"text": "x", "from_path": forged})
    assert (action, fp, stripped) == ("pass", None, True)
    assert body == {"text": "x"}


@pytest.mark.parametrize("forged", ["mira/mac/main", "garbage"])
def test_sender_check_drops_a_mismatching_session_frame(forged):
    out = SM.sender_check(PEER, {"text": "x", "from_path": forged, "to_path": MY_SESSION})
    assert out == ("drop", "session_from_mismatch", None, False)


# ---------- NACK guard + rate limit ------------------------------------------------------


def test_may_nack_never_a_nack_and_only_a_session_from_path():
    ok = {"msg_id": "msg-aaaaaaaaaaaa", "to_path": f"{SELF}/{LABEL}/x"}
    assert SM.may_nack(ok, PEER_SESSION)
    assert not SM.may_nack({**ok, "session_error": "unknown_session"}, PEER_SESSION)
    assert not SM.may_nack({**ok, "session_error": "bogus"}, PEER_SESSION)
    assert not SM.may_nack(ok, f"{PEER}/zeta")  # a host address has no session to answer
    assert not SM.may_nack(ok, None)
    assert not SM.may_nack({"to_path": ok["to_path"]}, PEER_SESSION)  # nothing to name
    assert not SM.may_nack({**ok, "msg_id": "bad id"}, PEER_SESSION)


def test_nack_limiter_one_per_from_path_and_four_per_agent_per_10s():
    lim = SM.NackLimiter()
    assert lim.allow(PEER, PEER_SESSION, 0.0)
    assert not lim.allow(PEER, PEER_SESSION, 5.0)
    assert lim.allow(PEER, PEER_SESSION, 10.0)
    lim = SM.NackLimiter()
    allowed = [lim.allow(PEER, f"{PEER}/zeta/s{i}", 1.0) for i in range(8)]
    assert allowed == [True] * 4 + [False] * 4
    assert lim.allow("other-agent", "other-agent/h/s", 1.0)  # another agent has its own budget
    assert lim.allow(PEER, f"{PEER}/zeta/s9", 11.5)


def test_nack_limiter_is_bounded_per_agent_and_overall():
    lim = SM.NackLimiter(per_agent=10_000)
    for i in range(200):
        lim.allow(PEER, f"{PEER}/zeta/s{i}", float(i) * 0.001)
    st = lim.stats()
    assert st["max_paths_per_agent"] <= SM.NACK_MAX_PATHS_PER_AGENT
    for i in range(SM.NACK_MAX_AGENTS + 50):
        lim.allow(f"a{i}", f"a{i}/h/s", 1.0)
    assert lim.stats()["agents"] <= SM.NACK_MAX_AGENTS


def test_build_nack_is_schema_valid_and_carries_no_from_path():
    nack = SM.build_nack(
        self_user=SELF,
        to_path=PEER_SESSION,
        failed_msg_id="msg-zeta-aaaaaaaaaaaa",
        error="unknown_session",
        msg_id="msg-" + "a" * 32,
        ts="2026-11-11T04:00:00+00:00",
    )
    assert "from_path" not in nack
    assert (nack["to"], nack["to_path"], nack["in_reply_to"], nack["topic"]) == (
        PEER,
        PEER_SESSION,
        "msg-zeta-aaaaaaaaaaaa",
        "session",
    )
    assert not list(_validator("dm.v1.json").iter_errors(nack))


# ---------- strict parse --------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        b'{"text": "x", "n": NaN}',
        b'{"text": "x", "n": Infinity}',
        b'{"text": "x", "n": -Infinity}',
        b'\xef\xbb\xbf{"text": "x"}',
        b'{"text": "x", "to_path": "a/b", "to_path": "c/d"}',
    ],
)
def test_parse_payload_flags_json_that_only_a_lenient_parser_accepts(raw):
    kind, value = SM.parse_payload(raw)
    assert kind == "ambiguous"
    assert isinstance(value, dict)


def test_parse_payload_strict_object_plain_text_and_bad_utf8():
    assert SM.parse_payload(b'{"text": "x"}') == ("json", {"text": "x"})
    assert SM.parse_payload(b"[1, 2]") == ("json", [1, 2])
    assert SM.parse_payload(b"") == ("json", {})
    assert SM.parse_payload(b"just words") == ("text", "just words")
    kind, value = SM.parse_payload(b"caf\xe9 \xff")
    assert kind == "text" and "�" in value
    deep = b"[" * 100_000 + b"]" * 100_000
    assert SM.parse_payload(deep)[0] in ("text", "ambiguous")  # never raises


def test_bom_constant_is_escaped_in_the_source_and_still_detected():
    """The scanner flags a literal invisible character in plugin source, so the BOM
    lives in the module as an escape; what matters is that the runtime value and
    every detection path are unchanged."""
    assert SM._BOM == "\ufeff"
    assert SM._BOM == b"\xef\xbb\xbf".decode("utf-8")
    assert SM.parse_payload(SM._BOM.encode("utf-8") + b'{"text": "x"}') == ("ambiguous", {"text": "x"})
    assert SM.caller_session_fields(None, SM._BOM + '{"from_path": "mira/mac/main"}') == ["from_path"]
    src = Path(SM.__file__).read_text(encoding="utf-8")
    assert "\ufeff" not in src, "session_messaging.py must not carry a raw invisible character"


# ---------- caller-supplied path fields --------------------------------------------------------


@pytest.mark.parametrize("key", ["from_path", "to_path", "session_error"])
def test_caller_fields_refused_as_tool_args(key):
    assert SM.caller_session_fields({"peer": PEER, "text": "x", key: "a/b"}, "x") == [key]


@pytest.mark.parametrize(
    "text",
    [
        '{"text": "x", "to_path": "pegasus/zeta/main"}',
        '  {"from_path": "mira/mac/main", "text": "x"}',
        '\ufeff{"session_error": "unknown_session"}',
        '{"text": "x", "to_path": "a/b", "n": NaN}',
    ],
)
def test_caller_fields_refused_inside_json_string_text(text):
    assert SM.caller_session_fields({}, text)


@pytest.mark.parametrize("text", ["plain words", '{"text": "x"}', '["to_path"]', "to_path: a/b", ""])
def test_caller_fields_ignore_innocent_text(text):
    assert SM.caller_session_fields({}, text) == []


def test_from_path_for_host_by_default_full_only_toward_a_session():
    assert SM.from_path_for(SELF, None, "") is None
    assert SM.from_path_for(SELF, LABEL, "") == MY_HOST
    assert SM.from_path_for(SELF, LABEL, f"{PEER}/zeta") == MY_HOST
    assert SM.from_path_for(SELF, LABEL, PEER_SESSION) == MY_SESSION


# ---------- adapter: the card ------------------------------------------------------------------


def test_card_with_label_accepts_session_and_validates(monkeypatch):
    monkeypatch.delenv("NATS_HOST_LABEL", raising=False)
    _, a = _adapter(extra={"identity_card": True})
    hb = a._heartbeat_payload()
    assert hb["card"]["host_label"] == LABEL
    # session_open is on by default now, so a labelled card advertises it.
    assert hb["card"]["accepts"] == ["dm", "session", "session_open"]
    assert not list(_validator("heartbeat.v1.json").iter_errors(hb))


def test_card_without_label_is_unchanged_and_validates(monkeypatch):
    monkeypatch.delenv("NATS_HOST_LABEL", raising=False)
    _, a = _adapter(label=None, extra={"identity_card": True})
    hb = a._heartbeat_payload()
    assert hb["card"] == {"v": 1, "runtime": "hermes", "accepts": ["dm"], "instances": [{"handle": "main"}]}
    assert not list(_validator("heartbeat.v1.json").iter_errors(hb))


def test_card_label_env_override_and_invalid_label(monkeypatch):
    monkeypatch.setenv("NATS_HOST_LABEL", "laptop")
    _, a = _adapter(extra={"identity_card": True})
    assert a._heartbeat_payload()["card"]["host_label"] == "laptop"
    monkeypatch.setenv("NATS_HOST_LABEL", "zeta.example")
    _, a = _adapter(extra={"identity_card": True})
    card = a._heartbeat_payload()["card"]
    assert "host_label" not in card and card["accepts"] == ["dm"]


# ---------- adapter: rule 0 on inbound DMs --------------------------------------------------------


@pytest.fixture(autouse=True)
def _no_env_label(monkeypatch):
    monkeypatch.delenv("NATS_HOST_LABEL", raising=False)


def test_session_frame_for_our_session_is_delivered_with_from_path():
    _, a = _adapter()
    _deliver(a, _frame(to_path=MY_SESSION, from_path=PEER_SESSION))
    assert len(a.handled_events) == 1
    ev = a.handled_events[0]
    assert PEER_SESSION in ev.text and "untrusted" in ev.text
    assert _nacks(a) == []


def test_host_address_naming_our_host_is_delivered():
    _, a = _adapter()
    _deliver(a, _frame(to_path=MY_HOST, from_path=f"{PEER}/zeta", topic="reply"))
    assert len(a.handled_events) == 1


@pytest.mark.parametrize("to_path", [f"{SELF}/laptop/main", f"{SELF}/laptop", f"cygnus/{LABEL}/main", "junk"])
def test_frames_for_another_host_or_agent_are_dropped_without_nack(to_path):
    _, a = _adapter()
    _deliver(a, _frame(to_path=to_path, from_path=PEER_SESSION))
    assert a.handled_events == []
    assert _nacks(a) == []


def test_unlabelled_hermes_drops_every_path_addressed_frame():
    _, a = _adapter(label=None)
    _deliver(a, _frame(to_path=MY_SESSION, from_path=PEER_SESSION))
    assert a.handled_events == []
    assert a._counters.get("session_unlabelled_drop") == 1


def test_unknown_session_is_dropped_and_nacked_once_schema_valid():
    # Opt out of session_open: with it on (the default) this frame would open a
    # conversation instead of NACKing as an unknown session.
    _, a = _adapter(extra={"session_open": {"enabled": False}})
    failed = _frame(to_path=f"{SELF}/{LABEL}/other", from_path=PEER_SESSION)
    _deliver(a, failed)
    assert a.handled_events == []
    assert a._counters.get("session_target_missing") == 1
    nacks = _nacks(a)
    assert len(nacks) == 1
    subject, nack = nacks[0]
    assert subject == f"agents.{SELF}.dm.{PEER}.session"
    assert nack["to_path"] == PEER_SESSION
    assert nack["in_reply_to"] == failed["msg_id"]
    assert nack["session_error"] == "unknown_session"
    assert "from_path" not in nack
    assert not list(_validator("dm.v1.json").iter_errors(nack))


def test_a_nack_is_never_nacked():
    _, a = _adapter()
    _deliver(
        a,
        _frame(to_path=f"{SELF}/{LABEL}/other", session_error="unknown_session", in_reply_to="msg-zeta-bbbbbbbbbbbb"),
    )
    assert a.handled_events == []
    assert _nacks(a) == []


def test_nack_rate_limit_per_from_path_and_per_agent():
    # Opt out of session_open: with it on (the default) a frame for a session other
    # than main opens a conversation instead of NACKing as unknown.
    _, a = _adapter(extra={"session_open": {"enabled": False}})
    for i in range(3):
        _deliver(a, _frame(to_path=f"{SELF}/{LABEL}/other", from_path=PEER_SESSION, msg_id=f"msg-same-{i:08d}"))
    assert len(_nacks(a)) == 1
    _, a = _adapter(extra={"session_open": {"enabled": False}})
    for i in range(7):
        _deliver(a, _frame(to_path=f"{SELF}/{LABEL}/other", from_path=f"{PEER}/zeta/s{i}", msg_id=f"msg-diff-{i:08d}"))
    assert len(_nacks(a)) == 4
    assert a._counters.get("session_nack_suppressed") == 3


def test_inbound_nack_for_our_session_is_a_notice_that_does_not_resolve_asks():
    _, a = _adapter()
    _deliver(a, _frame(to_path=MY_SESSION, session_error="unknown_session", in_reply_to="msg-aaaaaaaaaaaa"))
    assert len(a.handled_events) == 1
    assert "no reply" in a.handled_events[0].text.lower()
    # the turn's reply to a notice is suppressed: nothing goes back to the peer
    asyncio.run(a.send(PEER, "ok noted"))
    assert a._nc.published == []


# ---------- adapter: the sender check on every DM ---------------------------------------------------


def test_ordinary_dm_with_forged_from_path_is_delivered_stripped_and_counted():
    _, a = _adapter()
    _deliver(a, _frame(from_path="mira/mac/main", topic="reply"), subject=f"agents.{PEER}.dm.{SELF}.reply")
    assert len(a.handled_events) == 1
    ev = a.handled_events[0]
    assert "mira/mac/main" not in ev.text
    assert "from_path" not in ev.raw_message
    assert a._counters.get("from_path_mismatch") == 1


def test_session_frame_with_forged_from_path_is_dropped_never_nacked():
    _, a = _adapter()
    _deliver(a, _frame(to_path=f"{SELF}/{LABEL}/other", from_path="mira/mac/main"))
    _deliver(a, _frame(to_path=MY_SESSION, from_path="mira/mac/main"))
    assert a.handled_events == []
    assert _nacks(a) == []
    assert a._counters.get("session_from_mismatch") == 2


def test_live_frame_shows_from_path_and_the_reply_to_hint():
    mod, PlatformConfig = _load_adapter_module()

    class Ctx:
        def __init__(self):
            self.injected = []

        def inject_message(self, content, role="user", *, session_key=None, origin=None):
            self.injected.append(content)
            return True

    ctx = Ctx()
    a = mod.NatsAdapter(
        PlatformConfig(
            extra={
                "user": SELF,
                "host_label": LABEL,
                "live_session_key": "agent:main:telegram:dm:1",
                "routes": [{"subject": "agents.*.dm.{self}.>", "mode": "live"}],
                "state_dir": tempfile.mkdtemp(),
            }
        ),
        plugin_ctx=ctx,
    )
    a._user = SELF
    a._nc = FakeNatsClient()
    a._routes, _ = mod._parse_routes(a.config, SELF)
    a._explicit_routes = True
    a._live_session_known = lambda: True
    route = mod._classify(a._routes, DM_SUBJECT)
    msg = RawMsg(DM_SUBJECT, json.dumps(_frame(to_path=MY_SESSION, from_path=PEER_SESSION)).encode())
    asyncio.run(a._on_message(msg, route))
    assert ctx.injected, "live frame not injected"
    frame = ctx.injected[0]
    assert f'from_path="{PEER_SESSION}"' in frame
    assert f'nats_reply(to="{PEER_SESSION}"' in frame


# ---------- adapter: strict parse on the inbound path ------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        b'{"text": "hi", "from_path": "mira/mac/main", "n": NaN}',
        b'\xef\xbb\xbf{"text": "hi", "to_path": "pegasus/laptop/main"}',
        b'{"text": "hi", "to_path": "pegasus/laptop/main", "to_path": "pegasus/zeta/main"}',
    ],
)
def test_ambiguous_json_on_a_dm_subject_is_dropped(raw):
    _, a = _adapter()
    _deliver(a, raw, subject=f"agents.{PEER}.dm.{SELF}.reply")
    assert a.handled_events == []
    assert a._counters.get("dm_ambiguous_json_dropped") == 1


def test_plain_text_and_bad_utf8_dm_still_deliver_as_text():
    _, a = _adapter()
    _deliver(a, b"plain hello", subject=f"agents.{PEER}.dm.{SELF}.reply")
    _deliver(a, b"caf\xe9 bytes", subject=f"agents.{PEER}.dm.{SELF}.reply")
    assert [e.text for e in a.handled_events][0] == "plain hello"
    assert len(a.handled_events) == 2


def test_ambiguous_json_on_a_non_dm_subject_keeps_legacy_parse():
    _, a = _adapter()
    _deliver(a, b'{"text": "nan event", "n": NaN}', subject=f"agents.{PEER}.broadcast.fleet")
    assert len(a.handled_events) == 1
    assert a.handled_events[0].text == "nan event"


# ---------- adapter: outbound from_path / to_path -------------------------------------------------------


def _with_loop(a):
    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_forever, daemon=True).start()
    a._loop = loop
    return loop


def test_tool_dm_stamps_the_host_address(monkeypatch):
    mod, a = _adapter()
    mod._set_active_adapter(a)
    loop = _with_loop(a)
    try:
        out = mod.nats_send_tool({"peer": PEER, "text": "hi"})
    finally:
        loop.call_soon_threadsafe(loop.stop)
    assert out.startswith("Sent DM")
    _subject, body = a._nc.published[-1]
    assert body["from_path"] == MY_HOST and "to_path" not in body
    assert not list(_validator("dm.v1.json").iter_errors(body))


def test_unlabelled_tool_dm_stamps_nothing(monkeypatch):
    mod, a = _adapter(label=None)
    mod._set_active_adapter(a)
    loop = _with_loop(a)
    try:
        mod.nats_send_tool({"peer": PEER, "text": "hi"})
    finally:
        loop.call_soon_threadsafe(loop.stop)
    _subject, body = a._nc.published[-1]
    assert "from_path" not in body and "to_path" not in body


def test_turn_reply_to_a_session_frame_routes_back_with_our_full_address():
    _, a = _adapter()
    _deliver(a, _frame(to_path=MY_SESSION, from_path=PEER_SESSION, topic="session"))
    asyncio.run(a.send(PEER, "the answer"))
    subject, body = a._nc.published[-1]
    assert subject == f"agents.{SELF}.dm.{PEER}.session"
    assert body["to_path"] == PEER_SESSION
    assert body["from_path"] == MY_SESSION
    assert not list(_validator("dm.v1.json").iter_errors(body))


def test_turn_reply_to_a_host_addressed_dm_routes_to_that_host():
    _, a = _adapter()
    _deliver(a, _frame(from_path=f"{PEER}/zeta"), subject=f"agents.{PEER}.dm.{SELF}.reply")
    asyncio.run(a.send(PEER, "the answer"))
    _subject, body = a._nc.published[-1]
    assert body["to_path"] == f"{PEER}/zeta"
    assert body["from_path"] == MY_HOST


def test_turn_reply_after_a_stripped_from_path_is_a_plain_dm():
    _, a = _adapter()
    _deliver(a, _frame(from_path="mira/mac/main"), subject=f"agents.{PEER}.dm.{SELF}.reply")
    asyncio.run(a.send(PEER, "the answer"))
    _subject, body = a._nc.published[-1]
    assert "to_path" not in body and body["from_path"] == MY_HOST


def test_nats_reply_to_an_address(monkeypatch):
    mod, a = _adapter()
    mod._set_active_adapter(a)
    loop = _with_loop(a)
    try:
        out = mod.nats_reply_tool({"to": PEER_SESSION, "in_reply_to": "msg-zeta-aaaaaaaaaaaa", "text": "yes"})
    finally:
        loop.call_soon_threadsafe(loop.stop)
    assert out.startswith("Sent reply to " + PEER_SESSION), out
    subject, body = a._nc.published[-1]
    assert subject == f"agents.{SELF}.dm.{PEER}.session"
    assert (body["to_path"], body["from_path"], body["in_reply_to"]) == (
        PEER_SESSION,
        MY_SESSION,
        "msg-zeta-aaaaaaaaaaaa",
    )
    assert not list(_validator("dm.v1.json").iter_errors(body))


@pytest.mark.parametrize(
    "args",
    [
        {"to": PEER_SESSION, "to_peer": PEER, "in_reply_to": "msg-aaaaaaaaaaaa", "text": "x"},
        {"to": "bot-zeta", "in_reply_to": "msg-aaaaaaaaaaaa", "text": "x"},
        {"to": "a/b/c/d", "in_reply_to": "msg-aaaaaaaaaaaa", "text": "x"},
        {"to": MY_SESSION, "in_reply_to": "msg-aaaaaaaaaaaa", "text": "x"},
        {"to": PEER_SESSION, "text": "x"},
    ],
)
def test_nats_reply_to_validation_publishes_nothing(monkeypatch, args):
    mod, a = _adapter()
    mod._set_active_adapter(a)
    assert mod.nats_reply_tool(args).startswith("Error:")
    assert a._nc.published == []


# ---------- adapter: refusal of caller-supplied path fields in every send tool ---------------------------

_TOOLS_ARGS = {
    "nats_send_tool": {"peer": PEER, "text": "x"},
    "nats_reply_tool": {"to_peer": PEER, "in_reply_to": "msg-aaaaaaaaaaaa", "text": "x"},
    "nats_ask_tool": {"peer": PEER, "text": "x", "timeout_s": 1},
    "nats_send_file_tool": {"peer": PEER, "path": "/nonexistent", "text": "x"},
}


@pytest.mark.parametrize("tool", sorted(_TOOLS_ARGS))
@pytest.mark.parametrize("key", ["from_path", "to_path", "session_error"])
def test_send_tools_refuse_caller_path_args(monkeypatch, tool, key):
    mod, a = _adapter()
    mod._set_active_adapter(a)
    loop = _with_loop(a)
    try:
        out = getattr(mod, tool)({**_TOOLS_ARGS[tool], key: "mira/mac/main"})
    finally:
        loop.call_soon_threadsafe(loop.stop)
    assert out.startswith("Error:") and key in out and "set by the plugin" in out, out
    assert a._nc.published == []


@pytest.mark.parametrize("tool", sorted(_TOOLS_ARGS))
@pytest.mark.parametrize(
    "text",
    [
        '{"text": "x", "to_path": "pegasus/zeta/main"}',
        '\ufeff{"from_path": "mira/mac/main", "text": "x"}',
        '{"session_error": "unknown_session", "n": NaN}',
    ],
)
def test_send_tools_refuse_path_fields_inside_json_string_text(monkeypatch, tool, text):
    mod, a = _adapter()
    mod._set_active_adapter(a)
    loop = _with_loop(a)
    try:
        out = getattr(mod, tool)({**_TOOLS_ARGS[tool], "text": text})
    finally:
        loop.call_soon_threadsafe(loop.stop)
    assert out.startswith("Error:") and "set by the plugin" in out, out
    assert a._nc.published == []


def test_stamp_overwrites_any_path_field_already_in_the_payload():
    # Defence in depth: whatever reaches the builder, the plugin owns these keys.
    _, a = _adapter()
    body = {"text": "x", "from_path": "mira/mac/main", "to_path": "x/y", "session_error": "session_gone"}
    a._stamp_paths(body, "")
    assert body == {"text": "x", "from_path": MY_HOST}
    a._stamp_paths(body, PEER_SESSION)
    assert body == {"text": "x", "from_path": MY_SESSION, "to_path": PEER_SESSION}
    _, a = _adapter(label=None)
    body = {"text": "x", "from_path": "mira/mac/main", "session_error": "session_gone"}
    a._stamp_paths(body, "")
    assert body == {"text": "x"}


def test_session_frames_carry_no_files_in_v1():
    for key in ("file", "file_ref"):
        dec = SM.inbound_step(
            peer=PEER, self_user=SELF, label=LABEL, body={"to_path": MY_SESSION, key: {}, "text": "x"}
        )
        assert (dec.kind, dec.reason) == ("drop", "session_file_dropped")


def test_caller_fields_ignore_broken_json_text():
    assert SM.caller_session_fields({}, '{"to_path": "a/b"') == []


def _ts_session_ask(msg_id="msg-zeta-6f1c2a9b4d3e5f706f1c2a9b4d3e5f70", ask_id="ask-1d2c3b4a59687706"):
    """"""
    return {
        "v": 1,
        "type": "dm",
        "ts": "2026-11-11T04:00:00Z",
        "from": PEER,
        "to": SELF,
        "text": "is the messaging MR green yet?",
        "msg_id": msg_id,
        "ask_id": ask_id,
        "to_path": MY_SESSION,
        "from_path": PEER_SESSION,
    }


def test_ts_session_ask_is_answered_by_the_turn_reply():
    _, a = _adapter()
    ask = _ts_session_ask()
    assert "topic" not in ask
    _deliver(a, ask, subject=DM_SUBJECT)
    assert len(a.handled_events) == 1
    assert "waiting for an answer" in a.handled_events[0].text
    asyncio.run(a.send(PEER, "yes, pipeline passed"))
    subject, body = a._nc.published[-1]
    assert subject == f"agents.{SELF}.dm.{PEER}.session"
    assert (body["in_reply_to"], body["ask_id"]) == (ask["msg_id"], ask["ask_id"])
    assert (body["to_path"], body["from_path"]) == (PEER_SESSION, MY_SESSION)
    assert "status" not in body  # a reply without status is final
    assert not list(_validator("dm.v1.json").iter_errors(body))


def test_session_reply_or_status_is_not_an_ask():
    _, a = _adapter()
    _deliver(a, {**_ts_session_ask(), "in_reply_to": "msg-aaaaaaaaaaaa"}, subject=DM_SUBJECT)
    _deliver(a, {**_ts_session_ask(), "text": "progress", "status": "working"}, subject=DM_SUBJECT)
    assert all("waiting for an answer" not in e.text for e in a.handled_events)


def test_nack_keeps_a_pending_ask_context_and_unaddresses_the_gone_session():
    _, a = _adapter()
    ask = _ts_session_ask()
    _deliver(a, ask, subject=DM_SUBJECT)
    nack = _frame(to_path=MY_SESSION, session_error="unknown_session", in_reply_to="msg-aaaaaaaaaaaa")
    _deliver(a, {**nack, "text": "session message msg-aaaaaaaaaaaa was not delivered"})
    assert len(a.handled_events) == 2
    asyncio.run(a.send(PEER, "noted"))  # the notice turn's reply: suppressed
    assert a._nc.published == []
    asyncio.run(a.send(PEER, "the answer"))
    _subject, body = a._nc.published[-1]
    assert (body["in_reply_to"], body["ask_id"]) == (ask["msg_id"], ask["ask_id"])
    assert "to_path" not in body  # the session it named is gone: no reply is addressed to it


def test_ambiguous_drop_log_names_sender_and_subject_never_the_body(caplog):
    _, a = _adapter()
    with caplog.at_level("WARNING"):
        _deliver(a, b'{"text": "SECRET-BODY", "n": NaN}', subject=f"agents.{PEER}.dm.{SELF}.reply")
    line = next(r.getMessage() for r in caplog.records if "lenient" in r.getMessage())
    assert f'sender="{PEER}"' in line and f'subject="agents.{PEER}.dm.{SELF}.reply"' in line
    assert "SECRET-BODY" not in line


def test_session_topic_without_to_path_is_not_an_ask():
    _, a = _adapter()
    frame = {k: v for k, v in _ts_session_ask().items() if k != "to_path"}
    _deliver(a, frame, subject=DM_SUBJECT)
    assert len(a.handled_events) == 1
    assert "waiting for an answer" not in a.handled_events[0].text


def test_to_path_on_another_topic_does_not_make_an_ask():
    # Only topic `ask`, or topic `session` with a to_path, is a question.
    _, a = _adapter()
    frame = {**_ts_session_ask(), "to_path": MY_HOST, "from_path": f"{PEER}/zeta"}
    _deliver(a, frame, subject=f"agents.{PEER}.dm.{SELF}.reply")
    assert len(a.handled_events) == 1
    assert "waiting for an answer" not in a.handled_events[0].text
