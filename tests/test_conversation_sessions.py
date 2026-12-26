"""per-conversation NATS sessions behind `session_open`.

A session frame whose to_path names `<self>/<label>/<name>` (name != main) opens
or resumes its own Hermes session, keyed chat_id=<peer>, thread_id="sess/<name>",
and is never injected into the live (Telegram) session. Names are owner-bound,
capped (8 total, 2 per peer, open rate), expire after 24 h idle, and are
advertised on the card with `session_open` in accepts. Replies from a
conversation carry its own address. The feature is ON by default (absent key,
true, or a mapping without 'enabled'); off is the boolean false, the
recognized off literals ("false"/"no"/"off"/"0"/0), or any other 'enabled'
value (off with one warning); off builds no registry at all.

The security properties each test pins are named in its docstring.
"""

from __future__ import annotations

import asyncio
import json
import logging
import tempfile

import pytest
from redact_helpers import R
from test_adapter_behavior import FakeKanbanBridge, FakeNatsClient, _load_adapter_module
from test_session_addressing import RawMsg, _validator

import conversation_sessions as CS
import session_messaging as SM

SELF = "bot-channel"
LABEL = "channel"
PEER = "bot-mira"
OTHER = "bot-zeta"
PEER_SESSION = f"{PEER}/mac/leader"
OTHER_SESSION = f"{OTHER}/zeta/messaging"
MAIN = f"{SELF}/{LABEL}/main"
HOST = f"{SELF}/{LABEL}"
CONV = f"{SELF}/{LABEL}/leader-work"
LIVE_KEY = "agent:main:telegram:dm:100000001"

ON = {"enabled": True}


def _subject(peer=PEER, topic="session"):
    return f"agents.{peer}.dm.{SELF}.{topic}"


class FakeStore:
    """The two SessionStore calls mapping uses (gateway/session.py v0.23.3)."""

    def __init__(self):
        self.ids = {}

    def peek_session_id(self, session_key):
        return self.ids.get(session_key)


def _key(source):
    thread = getattr(source, "thread_id", None)
    return f"agent:main:nats:dm:{source.chat_id}" + (f":{thread}" if thread else "")


def _adapter(session_open=None, label=LABEL, routes=None, extra=None, state_dir=None):
    mod, PlatformConfig = _load_adapter_module()
    cfg = {"user": SELF, "state_dir": state_dir or tempfile.mkdtemp(prefix="nats-conv-")}
    if label is not None:
        cfg["host_label"] = label
    if session_open is not None:
        cfg["session_open"] = session_open
    if routes is not None:
        cfg["routes"] = routes
        cfg["live_session_key"] = LIVE_KEY
    cfg.update(extra or {})
    a = mod.NatsAdapter(PlatformConfig(extra=cfg))
    a._user = SELF
    a._nc = FakeNatsClient()
    a._kanban_bridge = FakeKanbanBridge()
    a._source_session_key = _key
    a._session_store = FakeStore()
    a.live_injections = []

    def _record_live(text, route, **kw):
        a.live_injections.append(text)
        return True

    a._inject_live = _record_live
    return mod, a


LIVE_DM_ROUTES = [{"subject": f"agents.*.dm.{SELF}.>", "mode": "live"}]


def _live_route(mod):
    return mod.Route(f"agents.*.dm.{SELF}.>", "live")


_seq = [0]


def _frame(to_path=CONV, from_path=PEER_SESSION, text=None, **kw):
    _seq[0] += 1
    body = {
        "v": 1,
        "type": "dm",
        "ts": "2026-11-25T04:00:00Z",
        "from": PEER,
        "to": SELF,
        "text": text or f"work item {_seq[0]}",
        "msg_id": f"msg-conv-{_seq[0]:012d}",
    }
    if to_path is not None:
        body["to_path"] = to_path
    if from_path is not None:
        body["from_path"] = from_path
    body.update(kw)
    return {k: v for k, v in body.items() if v is not None}


def _deliver(a, body, subject=None, route=None):
    asyncio.run(a._on_message(RawMsg(subject or _subject(), json.dumps(body).encode()), route))


def _nacks(a):
    return [b for _s, b in a._nc.published if isinstance(b, dict) and "session_error" in b]


def _open_count(a):
    conv = getattr(a, "_conv", None)
    return conv.count() if conv is not None else 0


def _sources(a):
    return [(e.source.chat_id, getattr(e.source, "thread_id", None)) for e in a.handled_events]


@pytest.fixture(autouse=True)
def _no_env_label(monkeypatch):
    monkeypatch.delenv("NATS_HOST_LABEL", raising=False)


# ---------- pure: config ---------------------------------------------------------------------


@pytest.mark.parametrize("raw", [None, True, {}, {"max_sessions": 8}])
def test_config_is_on_by_default(raw):
    # Absent (None), true, and a mapping without 'enabled' are all on, quietly:
    # a mapping may set caps without restating the default.
    cfg, warnings = CS.parse_config(raw)
    assert cfg.enabled is True and warnings == []


@pytest.mark.parametrize(
    "raw",
    [
        False,
        {"enabled": False},
        {"enabled": "false"},
        {"enabled": "no"},
        {"enabled": "off"},
        {"enabled": "0"},
        {"enabled": 0},
    ],
)
def test_config_is_off_on_explicit_off_literals(raw):
    # The opt-out and its string/int spellings are recognized and quiet.
    cfg, warnings = CS.parse_config(raw)
    assert cfg.enabled is False and warnings == []


@pytest.mark.parametrize(
    "raw",
    [
        "true",
        "yes",
        1,
        [],
        {"enabled": "true"},
        {"enabled": 1},
        {"enabled": "yes"},
        {"enabled": 3.5},
        {"enabled": ["true"]},
    ],
)
def test_config_is_off_with_one_warning_on_garbage(raw):
    # A non-boolean-ish 'enabled' (and a malformed non-dict) fails safe to off with
    # exactly one warning; nothing else in the mapping gets a second one.
    cfg, warnings = CS.parse_config(raw)
    assert cfg.enabled is False
    assert len(warnings) == 1
    if isinstance(raw, dict):
        assert warnings == ["nats: session_open.enabled must be true/false; conversation sessions are off"]
    else:
        assert warnings == ["nats: session_open must be true/false or a mapping; conversation sessions are off"]


def test_config_garbage_enabled_does_not_warn_about_its_other_keys():
    # The garbage-'enabled' warning replaces the parse of the rest of the mapping;
    # its other keys (even out-of-bounds ones) are not parsed, so no further warnings.
    cfg, warnings = CS.parse_config({"enabled": "true", "max_sessions": 99, "max_per_peer": 50})
    assert cfg.enabled is False and warnings == [
        "nats: session_open.enabled must be true/false; conversation sessions are off"
    ]


def test_config_empty_enabled_is_off_with_one_warning():
    # 'enabled:' present but null is neither an opt-in nor an opt-out, so it fails
    # safe to off with exactly one warning; a MISSING enabled stays the default on.
    cfg, warnings = CS.parse_config({"enabled": None})
    assert cfg.enabled is False
    assert warnings == ["nats: session_open.enabled is empty; conversation sessions are off"]
    cfg, warnings = CS.parse_config({})
    assert cfg.enabled is True and warnings == []


def test_config_unknown_key_warns_once_and_stays_on():
    # A misspelled KEY (not value) is ignored with one warning; the enabled state
    # is decided from the real 'enabled' key, which is missing here, so it stays ON.
    cfg, warnings = CS.parse_config({"enabeld": False})
    assert cfg.enabled is True
    assert warnings == ["nats: session_open has unknown keys: 'enabeld'; ignoring them"]


def test_config_unknown_keys_are_all_named_in_one_warning():
    # Every unknown key is named in the single warning, sorted by repr, so two
    # typos do not produce two log lines.
    cfg, warnings = CS.parse_config({"foo": 1, "bar": 2})
    assert cfg.enabled is True
    assert warnings == ["nats: session_open has unknown keys: 'bar', 'foo'; ignoring them"]


def test_config_unknown_key_does_not_stop_known_values_parsing():
    # An unknown key is ignored, but the known keys still parse normally.
    cfg, warnings = CS.parse_config({"enabeld": False, "max_sessions": 8})
    assert cfg.enabled is True and cfg.max_sessions == 8
    assert warnings == ["nats: session_open has unknown keys: 'enabeld'; ignoring them"]


def test_config_garbage_enabled_with_unknown_key_still_warns_once():
    # The garbage-'enabled' early return replaces the rest of the parse, so an
    # unknown key present alongside it does not add a second warning.
    cfg, warnings = CS.parse_config({"enabled": "true", "enabeld": False})
    assert cfg.enabled is False
    assert warnings == ["nats: session_open.enabled must be true/false; conversation sessions are off"]


def test_config_empty_enabled_and_unknown_key_warn_twice():
    # An empty 'enabled' and an unknown key are independent faults, so both are named.
    cfg, warnings = CS.parse_config({"enabled": None, "enabeld": False})
    assert cfg.enabled is False
    assert warnings == [
        "nats: session_open.enabled is empty; conversation sessions are off",
        "nats: session_open has unknown keys: 'enabeld'; ignoring them",
    ]


def test_config_defaults_and_bounds():
    cfg, warnings = CS.parse_config(True)
    assert (cfg.enabled, cfg.idle_ttl_s, cfg.max_sessions, cfg.max_per_peer) == (True, 86400, 8, 2)
    assert (cfg.opens_per_peer, cfg.opens_window_s) == (4, 600)
    assert cfg.notice_senders == () and warnings == []
    cfg, warnings = CS.parse_config({"enabled": True, "max_sessions": 99, "max_per_peer": 50, "idle_ttl_s": 1})
    assert cfg.max_sessions == 31 and cfg.max_per_peer == 31 and cfg.idle_ttl_s == 60 and len(warnings) == 3
    cfg, _ = CS.parse_config({"enabled": True, "notice_senders": ["ok", "bad.name"]})
    assert cfg.notice_senders == ()


def test_thread_ids_never_collide_with_context_ids_or_main():
    assert CS.thread_id_for("leader-work") == "sess/leader-work"
    assert CS.name_from_thread("sess/leader-work") == "leader-work"
    for t in ("leader-work", "ctx-1", "sess/main", "sess/Bad", "sess/a/b", None, 3):
        assert CS.name_from_thread(t) is None


# ---------- pure: registry -----------------------------------------------------------------------


def _reg(**kw):
    cfg, _ = CS.parse_config({"enabled": True, **kw})
    return CS.Registry(cfg)


def test_registry_open_resume_and_owner_binding():
    r = _reg()
    assert r.admit("leader-work", PEER, 0.0) == ("open", "")
    assert r.admit("leader-work", PEER, 1.0) == ("resume", "")
    assert r.admit("leader-work", OTHER, 2.0) == ("refused", "not_owner")
    assert r.admit("main", PEER, 2.0) == ("refused", "reserved")
    assert r.admit("Bad", PEER, 2.0) == ("refused", "bad_name")
    assert r.entries(3.0) == [("leader-work", PEER)]


def test_registry_caps_refuse_and_never_evict():
    r = _reg(max_sessions=5, max_per_peer=2)
    assert [r.admit(f"a{i}", "p1", float(i))[0] for i in range(3)] == ["open", "open", "refused"]
    assert r.admit("a9", "p1", 9.0) == ("refused", "cap_peer")
    for p in ("p2", "p3"):
        for i in range(2):
            r.admit(f"{p}-{i}", p, 10.0)
    assert r.count() == 5
    assert r.admit("late", "p4", 11.0) == ("refused", "cap_total")
    # every original session is still there and still resumes
    assert all(r.admit(n, o, 12.0) == ("resume", "") for n, o in r.entries(12.0))


def test_registry_open_rate_limits_churn_after_expiry():
    r = _reg(idle_ttl_s=60, max_per_peer=4, opens_per_peer=4, opens_window_s=600)
    for i in range(4):
        assert r.admit(f"s{i}", PEER, float(i))[0] == "open"
    # all four expire, but the peer already opened four in this window
    assert r.admit("s9", PEER, 100.0) == ("refused", "open_rate")
    assert r.admit("s9", PEER, 700.0)[0] == "open"


def test_registry_idle_expiry_and_touch():
    r = _reg(idle_ttl_s=60)
    r.admit("w", PEER, 0.0)
    assert r.touch("w", PEER, 50.0)
    assert not r.touch("w", OTHER, 55.0)
    assert r.owner_of("w", 100.0) == PEER
    assert r.owner_of("w", 111.0) is None
    assert r.expire(111.0) == ["w"]
    assert r.admit("w", PEER, 112.0) == ("open", "")


def test_registry_persists_and_revalidates_on_load(tmp_path):
    cfg, _ = CS.parse_config({"enabled": True, "max_per_peer": 2})
    path = tmp_path / CS.STATE_FILE
    r = CS.Registry(cfg, path)
    r.admit("a", PEER, 100.0)
    r.admit("b", PEER, 101.0)
    assert (path.stat().st_mode & 0o777) == 0o600
    raw = json.loads(path.read_text())
    raw["sessions"] += [
        {"name": "main", "owner": PEER, "opened": 1, "last_seen": 1},
        {"name": "c", "owner": PEER, "opened": 102, "last_seen": 102},  # over the per-peer cap
        {"name": "Bad!", "owner": PEER, "opened": 1, "last_seen": 1},
        {"name": "d", "owner": "x.y", "opened": 1, "last_seen": 1},
        {"name": "e", "owner": OTHER, "opened": 50, "last_seen": 10**12},  # future: clamped to now
        "junk",
    ]
    path.write_text(json.dumps(raw))
    r2 = CS.Registry(cfg, path)
    warnings = r2.load(200.0)
    assert sorted(r2.entries(200.0)) == [("a", PEER), ("b", PEER), ("e", OTHER)]
    assert warnings and "5" in warnings[0]
    assert r2.owner_of("e", 200.0 + 86400) is None  # the future stamp did not keep it alive


# ---------- pure: rule 0 and from_path ------------------------------------------------------------


def test_rule0_conv_only_when_open_and_never_for_main():
    assert SM.rule0(CONV, self_user=SELF, label=LABEL) == ("missing", "leader-work")
    assert SM.rule0(CONV, self_user=SELF, label=LABEL, conv_open=True) == ("conv", "leader-work")
    assert SM.rule0(MAIN, self_user=SELF, label=LABEL, conv_open=True) == ("session", "main")
    assert SM.rule0(HOST, self_user=SELF, label=LABEL, conv_open=True) == ("host", None)
    assert SM.rule0(f"{SELF}/other/leader-work", self_user=SELF, label=LABEL, conv_open=True) == (
        "drop",
        "session_other_host",
    )


def test_from_path_for_a_conversation_is_always_its_full_address():
    assert SM.from_path_for(SELF, LABEL, PEER_SESSION) == MAIN
    assert SM.from_path_for(SELF, LABEL, PEER_SESSION, handle="leader-work") == CONV
    assert SM.from_path_for(SELF, LABEL, "", handle="leader-work") == CONV
    assert SM.from_path_for(SELF, LABEL, "", handle="Bad/x") == HOST  # invalid handle: today's rule
    assert SM.from_path_for(SELF, None, PEER_SESSION, handle="leader-work") is None


# ---------- 1/2: open, resume, never live ----------------------------------------------------------


def test_conv_frame_opens_its_own_session_and_is_never_injected_live():
    """Telegram is unreachable: a conversation frame on a LIVE DM route builds a
    platform=nats source and never calls the live injection."""
    mod, a = _adapter(ON, routes=LIVE_DM_ROUTES)
    _deliver(a, _frame(), route=_live_route(mod))
    assert a.live_injections == []
    assert _sources(a) == [(PEER, "sess/leader-work")]
    ev = a.handled_events[0]
    assert ev.source.user_id == PEER and ev.allow_gateway_control is False
    assert _nacks(a) == []


def test_default_absent_key_is_on_and_opens_a_conversation():
    """The feature is ON when session_open is absent (no key at all). A first frame
    opens the conversation and the card advertises session_open."""
    mod, a = _adapter(routes=LIVE_DM_ROUTES, extra={"identity_card": True})  # no session_open key -> default on
    assert a._conv is not None
    _deliver(a, _frame(), route=_live_route(mod))
    assert _sources(a) == [(PEER, "sess/leader-work")]
    assert a.live_injections == []
    card = a._heartbeat_payload()["card"]
    assert card["accepts"] == ["dm", "session", "session_open"]


def test_second_frame_resumes_and_another_name_gets_another_session():
    mod, a = _adapter(ON, routes=LIVE_DM_ROUTES)
    _deliver(a, _frame(), route=_live_route(mod))
    _deliver(a, _frame(), route=_live_route(mod))
    _deliver(a, _frame(to_path=f"{SELF}/{LABEL}/review"), route=_live_route(mod))
    assert _sources(a) == [(PEER, "sess/leader-work"), (PEER, "sess/leader-work"), (PEER, "sess/review")]
    assert a.live_injections == []


def test_main_host_and_plain_dms_keep_todays_live_routing_with_the_flag_on():
    """Only `main`, the host address and plain DMs may reach the live session; the
    route (and its authz, inside _inject_live) still applies to them."""
    mod, a = _adapter(ON, routes=LIVE_DM_ROUTES)
    _deliver(a, _frame(to_path=MAIN), route=_live_route(mod))
    _deliver(a, _frame(to_path=HOST, from_path=f"{PEER}/mac", topic="reply"), route=_live_route(mod))
    _deliver(a, _frame(to_path=None, from_path=None), subject=_subject(topic="reply"), route=_live_route(mod))
    assert len(a.live_injections) == 3 and a.handled_events == []


@pytest.mark.parametrize(
    "to_path",
    [
        f"{SELF}/{LABEL}/x",
        f"{SELF}/{LABEL}/telegram",
        f"{SELF}/{LABEL}/main-2",
        f"{SELF}/{LABEL}/100000001",
        f"{SELF}/{LABEL}/a" + "b" * 31,
    ],
)
def test_no_conversation_address_reaches_the_live_session(to_path):
    mod, a = _adapter(ON, routes=LIVE_DM_ROUTES)
    _deliver(a, _frame(to_path=to_path), route=_live_route(mod))
    assert a.live_injections == []
    assert all(t and t.startswith("sess/") for _c, t in _sources(a))


# ---------- 3: owner binding and cross-peer isolation -------------------------------------------------


def test_same_name_from_another_agent_is_nacked_and_never_dispatched():
    """Another peer's conversation is unreachable: the name is owner-bound and the
    owner is the subject sender, never a body field."""
    mod, a = _adapter(ON)
    _deliver(a, _frame())
    intruder = _frame(from_path=OTHER_SESSION, **{"from": OTHER})
    _deliver(a, intruder, subject=_subject(peer=OTHER))
    assert _sources(a) == [(PEER, "sess/leader-work")]
    (nack,) = _nacks(a)
    assert nack["session_error"] == "unknown_session" and nack["to_path"] == OTHER_SESSION
    assert nack["in_reply_to"] == intruder["msg_id"]
    assert a._counters.get("session_conv_refused") == 1
    assert not list(_validator("dm.v1.json").iter_errors(nack))


def test_a_forged_body_from_cannot_choose_the_owner():
    mod, a = _adapter(ON)
    _deliver(a, _frame(**{"from": OTHER}))  # subject says PEER
    assert _sources(a) == [(PEER, "sess/leader-work")]
    assert a._conv.entries(a._conv_now()) == [("leader-work", PEER)]


def test_shared_identity_lanes_share_one_conversation_by_design():
    """"""
    mod, a = _adapter(ON)
    _deliver(a, _frame(from_path=f"{PEER}/mac/lane-a"))
    _deliver(a, _frame(from_path=f"{PEER}/mac/lane-b"))
    assert _sources(a) == [(PEER, "sess/leader-work")] * 2


def test_shared_identity_receiver_only_the_labelled_host_opens():
    """"""
    mod, a = _adapter(ON)
    _deliver(a, _frame(to_path=f"{SELF}/other-host/leader-work"))
    assert a.handled_events == [] and _nacks(a) == []
    assert _open_count(a) == 0
    assert a._counters.get("session_other_host") == 1


def test_unlabelled_profile_never_opens_conversations():
    mod, a = _adapter(ON, label=None)
    assert getattr(a, "_conv", None) is None
    _deliver(a, _frame())
    assert a.handled_events == []


# ---------- 4: caps under a spammy peer --------------------------------------------------------------


def test_spammy_peer_is_capped_rate_limited_and_cannot_evict_anyone():
    # max_per_peer stays at the old 4 (not the new default 2) so the assertion
    # exercises the open-RATE limiter (4 opens/peer/600s), not the per-peer cap.
    mod, a = _adapter({"enabled": True, "max_sessions": 16, "max_per_peer": 4})
    _deliver(
        a, _frame(to_path=f"{SELF}/{LABEL}/owned", from_path=OTHER_SESSION, **{"from": OTHER}), subject=_subject(OTHER)
    )
    for i in range(40):
        _deliver(a, _frame(to_path=f"{SELF}/{LABEL}/spam-{i}", from_path=f"{PEER}/mac/s{i}"))
    threads = [t for _c, t in _sources(a)]
    assert threads.count("sess/owned") == 1
    assert len([t for t in threads if t.startswith("sess/spam-")]) == 4
    assert len(_nacks(a)) <= SM.NACK_PER_AGENT  # the NACK path stays rate-limited
    assert a._counters.get("session_conv_refused") == 36
    # the other peer's session survives and resumes
    _deliver(
        a, _frame(to_path=f"{SELF}/{LABEL}/owned", from_path=OTHER_SESSION, **{"from": OTHER}), subject=_subject(OTHER)
    )
    assert [t for _c, t in _sources(a)].count("sess/owned") == 2


def test_total_cap_refuses_a_new_peer_and_keeps_active_sessions():
    mod, a = _adapter({"enabled": True, "max_sessions": 4, "max_per_peer": 2})
    for p in ("p1", "p2"):
        for i in range(2):
            _deliver(
                a, _frame(to_path=f"{SELF}/{LABEL}/{p}-{i}", from_path=f"{p}/h/s", **{"from": p}), subject=_subject(p)
            )
    _deliver(a, _frame(to_path=f"{SELF}/{LABEL}/late", from_path="p3/h/s", **{"from": "p3"}), subject=_subject("p3"))
    assert len(a.handled_events) == 4
    assert [b["to_path"] for b in _nacks(a)] == ["p3/h/s"]
    assert sorted(n for n, _o in a._conv.entries(a._conv_now())) == ["p1-0", "p1-1", "p2-0", "p2-1"]


def test_a_nack_never_opens_a_conversation():
    mod, a = _adapter(ON)
    _deliver(a, _frame(session_error="unknown_session", in_reply_to="msg-aaaaaaaaaaaa"))
    assert a.handled_events == [] and _open_count(a) == 0 and _nacks(a) == []


# ---------- 5: idle expiry ---------------------------------------------------------------------------


def test_idle_expiry_unadvertises_and_a_later_frame_reopens_the_same_key():
    mod, a = _adapter({"enabled": True, "idle_ttl_s": 600}, extra={"identity_card": True})
    now = [1000.0]
    a._conv_now = lambda: now[0]
    _deliver(a, _frame())
    assert {"handle": "leader-work"} in a._identity_card_payload()["instances"]
    now[0] += 601
    assert a._identity_card_payload()["instances"] == [{"handle": "main"}]
    _deliver(a, _frame())
    assert _sources(a) == [(PEER, "sess/leader-work")] * 2


def test_registry_survives_a_restart(tmp_path):
    state = str(tmp_path / "nats")
    _m, a = _adapter(ON, state_dir=state, extra={"identity_card": True})
    _deliver(a, _frame())
    _m, b = _adapter(ON, state_dir=state, extra={"identity_card": True})
    assert {"handle": "leader-work"} in b._identity_card_payload()["instances"]
    _deliver(b, _frame(from_path=OTHER_SESSION, **{"from": OTHER}), subject=_subject(OTHER))
    assert b.handled_events == []  # still owned by PEER after the restart


# ---------- 6: replies carry the conversation's own address ----------------------------------------------


def test_turn_reply_from_a_conversation_carries_its_own_address():
    mod, a = _adapter(ON)
    _deliver(a, _frame())
    asyncio.run(a.send(PEER, "done", metadata={"thread_id": "sess/leader-work"}))
    subject, body = a._nc.published[-1]
    assert subject == f"agents.{SELF}.dm.{PEER}.session"
    assert body["to_path"] == PEER_SESSION
    assert body["from_path"] == CONV
    assert not list(_validator("dm.v1.json").iter_errors(body))


def test_turn_reply_from_main_still_says_main():
    mod, a = _adapter(ON)
    _deliver(a, _frame())
    _deliver(a, _frame(to_path=MAIN))
    asyncio.run(a.send(PEER, "done"))
    _subject, body = a._nc.published[-1]
    assert body["from_path"] == MAIN


def test_reply_keeps_the_conversation_alive():
    mod, a = _adapter({"enabled": True, "idle_ttl_s": 600})
    now = [1000.0]
    a._conv_now = lambda: now[0]
    _deliver(a, _frame())
    now[0] += 500
    asyncio.run(a.send(PEER, "still working", metadata={"thread_id": "sess/leader-work"}))
    now[0] += 500
    assert a._conv.owner_of("leader-work", now[0]) == PEER


def test_tool_reply_from_a_conversation_session_stamps_its_address(monkeypatch):
    """The tool learns its calling session from the dispatcher's session_id
    kwarg (tools/registry.py v0.23.3), mapped through SessionStore."""
    mod, a = _adapter(ON)
    _deliver(a, _frame())
    a._session_store.ids[_key(a._session_source(PEER, raw={}, thread_id="sess/leader-work"))] = "sid-conv"
    a._session_store.ids["agent:main:telegram:dm:100000001"] = "sid-tg"

    def fake_loop(adapter, coro, timeout=15.0):
        return asyncio.run(coro)

    mod._set_active_adapter(a)
    monkeypatch.setattr(mod, "_run_on_adapter_loop", fake_loop)
    mod.nats_reply_tool(
        {"to": PEER_SESSION, "text": "from conv", "in_reply_to": "msg-conv-000000000001"}, session_id="sid-conv"
    )
    assert a._nc.published[-1][1]["from_path"] == CONV
    mod.nats_reply_tool(
        {"to": PEER_SESSION, "text": "from tg", "in_reply_to": "msg-conv-000000000001"}, session_id="sid-tg"
    )
    assert a._nc.published[-1][1]["from_path"] == MAIN
    mod.nats_send_tool({"peer": PEER, "text": "plain from conv", "wait_receipt": False}, session_id="sid-conv")
    assert a._nc.published[-1][1]["from_path"] == CONV
    # toward another agent the conversation's name is not revealed
    mod.nats_send_tool({"peer": OTHER, "text": "elsewhere", "wait_receipt": False}, session_id="sid-conv")
    assert a._nc.published[-1][1]["from_path"] == HOST


# ---------- 7: the card --------------------------------------------------------------------------------


def test_card_advertises_open_conversations_with_session_open():
    mod, a = _adapter(
        {"enabled": True, "max_sessions": 31, "max_per_peer": 31, "opens_per_peer": 64}, extra={"identity_card": True}
    )
    for i in range(40):
        _deliver(a, _frame(to_path=f"{SELF}/{LABEL}/c{i}"))
    hb = a._heartbeat_payload()
    card = hb["card"]
    assert card["accepts"] == ["dm", "session", "session_open"]
    assert card["instances"][0] == {"handle": "main"}
    assert len(card["instances"]) == 32
    assert not list(_validator("heartbeat.v1.json").iter_errors(hb))


def test_flag_off_card_is_byte_identical():
    _m, a = _adapter({"enabled": False}, extra={"identity_card": True})
    _deliver(a, _frame())
    card = a._identity_card_payload()
    assert json.dumps(card) == json.dumps(
        {
            "v": 1,
            "runtime": "hermes",
            "accepts": ["dm", "session"],
            "instances": [{"handle": "main"}],
            "host_label": LABEL,
        }
    )


def test_explicit_false_builds_no_registry():
    """The opt-out (session_open: false, exactly the boolean) builds no registry at
    all, quietly: no warning, _conv is None, card unchanged, conv frames NACKed."""
    _m, a = _adapter({"enabled": False}, extra={"identity_card": True})
    assert a._conv is None
    _deliver(a, _frame())
    card = a._identity_card_payload()
    assert card["accepts"] == ["dm", "session"]
    assert len(card["instances"]) == 1


# ---------- flag off = today's behaviour ---------------------------------------------------------------


@pytest.mark.parametrize("session_open", [False, {"enabled": False}, "true"])
def test_flag_off_conversation_frame_is_todays_missing_session(session_open):
    mod, a = _adapter(session_open, routes=LIVE_DM_ROUTES)
    assert getattr(a, "_conv", None) is None
    failed = _frame()
    _deliver(a, failed, route=_live_route(mod))
    assert a.handled_events == [] and a.live_injections == []
    assert a._counters.get("session_target_missing") == 1
    (nack,) = _nacks(a)
    assert nack["in_reply_to"] == failed["msg_id"] and nack["session_error"] == "unknown_session"


def test_flag_off_wire_frames_are_identical_to_flag_on_for_main():
    """The reply to a `main` frame is the same frame with the flag on or off
    (ids and timestamps aside)."""
    out = []
    for so in (False, ON):
        _m, a = _adapter(so)
        _deliver(a, _frame(to_path=MAIN, msg_id="msg-fixed-000000000001", text="same"))
        asyncio.run(a.send(PEER, "answer"))
        _s, body = a._nc.published[-1]
        out.append({k: v for k, v in body.items() if k not in ("id", "msg_id", "ts", "timestamp")})
    assert out[0] == out[1]


# ---------- guards still run per frame ---------------------------------------------------------------


def test_e2e_enforcement_runs_before_a_conversation_opens():
    """The inbound e2e drop precedes admission: a dropped frame opens nothing."""
    mod, a = _adapter(ON)

    class DropAll:
        stats = {}

        def observe_inbound(self, *a, **k):
            return None

        def enforce_inbound(self, *a, **k):
            return "drop", "require_from: plaintext dropped"

    a._e2e = DropAll()
    _deliver(a, _frame())
    assert a.handled_events == [] and _open_count(a) == 0 and _nacks(a) == []


def test_sender_check_still_drops_a_forged_from_path_before_admission():
    mod, a = _adapter(ON)
    _deliver(a, _frame(from_path=OTHER_SESSION))  # subject sender is PEER
    assert a.handled_events == [] and _open_count(a) == 0
    assert a._counters.get("session_from_mismatch") == 1


def test_inbound_guard_counts_secret_shaped_text_in_a_conversation():
    mod, a = _adapter(ON)
    _deliver(a, _frame(text=f"token {R.token('vault_kv_token')}"))
    assert len(a.handled_events) == 1
    assert a._counters.get("secret_shaped_inbound") == 1


def test_files_are_still_refused_on_conversation_frames():
    mod, a = _adapter(ON)
    _deliver(a, _frame(file={"name": "x.txt", "mime": "text/plain", "size": 1, "sha256": "0" * 64, "data": "eA=="}))
    assert a.handled_events == [] and _open_count(a) == 0


# ---------- 8: notify_to per conversation ---------------------------------------------------------


def test_own_session_address_maps_a_conversation_session_id(tmp_path, monkeypatch):
    mod, a = _adapter(ON)
    monkeypatch.setenv("HERMES_HOME", str(a._identity.home))
    mod._set_active_adapter(a)
    try:
        _deliver(a, _frame())
        a._session_store.ids[_key(a._session_source(PEER, raw={}, thread_id="sess/leader-work"))] = "sid-conv"
        assert mod._own_session_address("sid-conv") == CONV
        assert mod._own_session_address("sid-telegram") == MAIN
        assert mod._own_session_address("") == MAIN
        assert mod._own_session_address() == MAIN
    finally:
        mod._clear_active_adapter(a)


def test_own_session_address_ignores_session_ids_with_the_flag_off(monkeypatch):
    mod, a = _adapter({"enabled": False})
    monkeypatch.setenv("HERMES_HOME", str(a._identity.home))
    mod._set_active_adapter(a)
    try:
        assert mod._own_session_address("sid-conv") == MAIN
    finally:
        mod._clear_active_adapter(a)


RID = "req-0123456789abcdef"


def _bind(a, rid=RID, name="leader-work", owner=PEER):
    return a._conv_bind_request(rid, name, owner)


def test_binding_requires_the_live_owner():
    mod, a = _adapter(ON)
    _deliver(a, _frame())
    assert not _bind(a, owner=OTHER)
    assert not _bind(a, name="never-opened")
    assert not _bind(a, rid="bad id!")


def test_each_owner_guard_alone_keeps_the_name_from_another_agent():
    """Two independent guards keep a conversation's name away from other agents:
    the session_id mapping filters by owner, and the stamp re-checks the owner.
    Each is pinned on its own."""
    mod, a = _adapter(ON)
    _deliver(a, _frame())
    a._session_store.ids[_key(a._session_source(PEER, raw={}, thread_id="sess/leader-work"))] = "sid-conv"
    assert a._conv_name_for_session("sid-conv", PEER) == "leader-work"
    assert a._conv_name_for_session("sid-conv", OTHER) == ""
    asyncio.run(a.publish_dm(OTHER, "hi", self_handle="leader-work"))
    assert a._nc.published[-1][1]["from_path"] == HOST
    asyncio.run(a.publish_dm(PEER, "hi", self_handle="leader-work"))
    assert a._nc.published[-1][1]["from_path"] == CONV


def test_a_peer_core_refuses_opens_nothing_and_the_card_is_unchanged():
    """Fix 2: session opening is gated on core's own sender authorization
    (BasePlatformAdapter._is_sender_authorized, NATS_ALLOWED_USERS) before any
    slot is taken or any name advertised."""
    mod, a = _adapter(ON, extra={"identity_card": True})
    a._is_sender_authorized = lambda uid, chat_type=None, chat_id=None, **k: uid == PEER
    before = json.dumps(a._identity_card_payload())
    for i in range(6):
        _deliver(
            a,
            _frame(to_path=f"{SELF}/{LABEL}/x{i}", from_path=OTHER_SESSION, **{"from": OTHER}),
            subject=_subject(OTHER),
        )
    assert a.handled_events == [] and _open_count(a) == 0
    assert json.dumps(a._identity_card_payload()) == before
    assert a._counters.get("session_conv_refused_unauthorized") == 6
    _deliver(a, _frame())  # the allowed peer still opens
    assert _sources(a) == [(PEER, "sess/leader-work")]


@pytest.mark.parametrize("verdict", [False, None])
def test_an_unknown_authz_verdict_fails_closed(verdict):
    mod, a = _adapter(ON)
    a._is_sender_authorized = lambda *a, **k: verdict
    _deliver(a, _frame())
    assert a.handled_events == [] and _open_count(a) == 0


def test_an_old_core_without_the_authz_api_opens_nothing(caplog):
    """"""
    mod, a = _adapter(ON, extra={"identity_card": True})
    del mod.BasePlatformAdapter._is_sender_authorized  # the stub base stands in for modern core
    with caplog.at_level(logging.WARNING):
        for i in range(6):
            _deliver(a, _frame(to_path=f"{SELF}/{LABEL}/x{i}", from_path=PEER_SESSION))
    assert a.handled_events == [] and _open_count(a) == 0
    assert a._counters.get("session_conv_refused_unauthorized") == 6
    before = json.dumps(a._identity_card_payload())
    _deliver(a, _frame(to_path=f"{SELF}/{LABEL}/x9", from_path=PEER_SESSION))
    assert json.dumps(a._identity_card_payload()) == before  # the card was never advertised
    assert caplog.text.count("conversation sessions need core >= v0.23.3") == 1  # one warning, not one per frame


def test_the_loop_breaker_runs_before_a_conversation_opens():
    """Fix 2: a gateway auto-notice aimed at a new name opens nothing."""
    mod, a = _adapter(ON)
    _deliver(a, _frame(text="⏳ Gateway is restarting, your message is queued"))
    assert a.handled_events == [] and _open_count(a) == 0


def test_loop_breaker_state_is_per_conversation():
    """Fix 3: the same text in two conversations is delivered twice, and a
    suppressed reply in one conversation does not swallow another's or main's."""
    mod, a = _adapter(ON)
    _deliver(a, _frame(text="same words"))
    _deliver(a, _frame(to_path=f"{SELF}/{LABEL}/review", text="same words"))
    _deliver(a, _frame(to_path=MAIN, text="same words"))
    assert _sources(a) == [(PEER, "sess/leader-work"), (PEER, "sess/review"), (PEER, None)]
    _deliver(a, _frame(to_path=f"{SELF}/{LABEL}/review", text="⏳ Subagent working"))
    n = len(a._nc.published)
    asyncio.run(a.send(PEER, "conv answer", metadata={"thread_id": "sess/leader-work"}))
    asyncio.run(a.send(PEER, "main answer"))
    asyncio.run(a.send(PEER, "review answer", metadata={"thread_id": "sess/review"}))
    sent = [b["text"] for _s, b in a._nc.published[n:]]
    assert sent == ["conv answer", "main answer"]


def test_main_loop_breaker_is_unchanged():
    mod, a = _adapter(ON)
    _deliver(a, _frame(to_path=MAIN, text="dup"))
    _deliver(a, _frame(to_path=MAIN, text="dup"))
    assert len(a.handled_events) == 1


@pytest.mark.parametrize("bad", ["NaN", "Infinity", "-Infinity"])
def test_non_finite_stored_timestamps_are_dropped_on_load(tmp_path, bad):
    """Fix 4: a NaN/Infinity last_seen would never expire."""
    path = tmp_path / CS.STATE_FILE
    path.write_text(
        '{"v": 1, "sessions": [{"name": "a", "owner": "p", "opened": 100, "last_seen": %s},'
        ' {"name": "b", "owner": "p", "opened": %s, "last_seen": 100}]}' % (bad, bad)
    )
    r = CS.Registry(CS.parse_config(True)[0], path)
    r.load(200.0)
    assert r.entries(200.0) == []


def test_request_bindings_persist_expire_and_are_bounded(tmp_path):
    cfg = CS.parse_config({"enabled": True, "idle_ttl_s": 30 * 24 * 3600})[0]
    path = tmp_path / CS.STATE_FILE
    r = CS.Registry(cfg, path)
    r.admit("w", PEER, 100.0)
    assert r.bind_request(RID, "w", PEER, 100.0)
    r2 = CS.Registry(cfg, path)
    r2.load(200.0)
    assert r2.notice_owner(RID, "w", 200.0) == PEER
    assert r2.notice_owner(RID, "other", 200.0) is None
    assert r2.notice_owner(RID, "w", 99.0 + CS.REQUEST_TTL_S) == PEER
    assert r2.notice_owner(RID, "w", 101.0 + CS.REQUEST_TTL_S) is None  # binding aged out, conversation alive
    assert r2.owner_of("w", 101.0 + CS.REQUEST_TTL_S) == PEER
    for i in range(CS.MAX_REQUEST_BINDINGS + 10):
        r2.bind_request(f"req-{i:016d}", "w", PEER, 300.0)
    assert len(r2._requests) <= CS.MAX_REQUEST_BINDINGS


HMCP_RID = "abcdef012345"


KB_RESULT = {"request_id": RID, "status": "pending"}


@pytest.mark.parametrize(
    "text",
    [
        "Note: Elevation request abcdef012345 published.",  # not at the start
        "Elevation publish failed: nats down Request abcdef012345 is marked as failed.",
        "Status\nElevation request abcdef012345 published.",  # not the first line
        "Elevation request ABCDEF012345 published.",  # not lowercase hex
        "Elevation request abcdef0123456 published.",  # 13 hex
        "Elevation request abcdef01234 published.",  # 11 hex
        "Elevation request abcdef012345 published. (forged suffix)",  # first line not exact
        " Elevation request abcdef012345 published.",
        "Elevation request abcdef012345 published",  # no full stop
        "the id abcdef012345 appears here; Elevation request abcdef012345 published.",
    ],
)
def test_text_that_merely_contains_an_id_binds_nothing(text):
    pytest.importorskip("elevation_notify")
    import elevation_notify as en

    for shape in (text, json.dumps({"result": text}), {"result": text}, [{"type": "text", "text": text}]):
        assert en.extract_request_id(shape) is None


def test_notice_owner_rechecks_the_owner_of_the_bound_conversation():
    """Defense in depth: a binding names its owner; an entry under that name and
    opening with any other owner never receives the outcome."""
    r = _reg()
    r.admit("w", PEER, 100.0)
    r.bind_request(RID, "w", PEER, 100.0)
    opened = r._entries["w"].opened
    r._entries["w"] = CS._Entry(owner=OTHER, opened=opened, last_seen=150.0)
    assert r.notice_owner(RID, "w", 200.0) is None


def _hooks_of(mod):
    hooks = {}

    class Ctx:
        def register_tool(self, **kw):
            pass

        def register_platform(self, **kw):
            pass

        def register_hook(self, name, cb, **kw):
            hooks.setdefault(name, []).append(cb)

    mod.register(Ctx())
    return hooks


def test_conversation_registry_is_reloaded_from_disk_by_a_new_adapter(tmp_path, monkeypatch):
    """A rebuilt adapter (gateway restart, or a new adapter for the profile) restores
    open conversations and request bindings from the per-profile state file."""
    state = str(tmp_path / "nats")
    _m, a = _adapter(ON, state_dir=state)
    _deliver(a, _frame())
    assert _bind(a, rid=HMCP_RID)
    _m2, b = _adapter(ON, state_dir=state)
    assert b._conv.notice_owner(HMCP_RID, "leader-work", b._conv_now()) == PEER


@pytest.mark.parametrize("raw", [None, True, {}, {"enabled": True}])
def test_the_default_notice_senders_apply_to_every_way_of_switching_it_on(raw):
    cfg, _ = CS.parse_config(raw, ("approvals",))
    assert cfg.enabled and cfg.notice_senders == ("approvals",)


def test_a_config_that_names_its_notice_senders_wins():
    cfg, _ = CS.parse_config({"notice_senders": ["other"]}, ("approvals",))
    assert cfg.notice_senders == ("other",)
