"""a live DM that core's authorization refuses must never
be receipted as delivered; it falls back and raises notice.

``AuthzCore`` below is that core: True at queue time, then the dispatcher reads the
stored origin from the same state.db the plugin reads and denies an empty user_id.
"""

import asyncio
import json
import sqlite3

import pytest
from test_delivery import LIVE_KEY, SELF, _adapter, _load_adapter_module
from test_delivery_receipts import _deliver_and_settle, _dm, _receipts
from test_live_session_authority import SID, _authority_home, _human_admission

NOTICE = f"agents.{SELF}.dm.bridge.delivery-held"
OWNER = "100000001"
DENIED_LOG = "Plugin message injection denied by current gateway authorization"


def _origin(user_id, **extra):
    origin = {"platform": "telegram", "chat_id": OWNER, "chat_type": "dm", "user_id": user_id, "profile": "default"}
    origin.update(extra)
    return origin


def _home(tmp_path, monkeypatch, origin):
    return _authority_home(
        tmp_path,
        monkeypatch,
        admissions=[_human_admission(SID, 2)],
        entry_extra={"origin": origin},
    )


def _stored_origin(home):
    con = sqlite3.connect(home / "state.db")
    try:
        (entry_json,) = con.execute(
            "SELECT entry_json FROM gateway_routing WHERE session_key = ?", (LIVE_KEY,)
        ).fetchone()
    finally:
        con.close()
    return json.loads(entry_json)["origin"]


class AuthzCore:
    """Hermes core's keyed plugin injection, as far as authorization goes.

    mode="async": inject_message returns True (queued); the dispatcher then denies a
    stored origin without a user_id (gateway/authz_mixin.py _principal_authorized).
    mode="raise": the refusal is raised synchronously. mode="false": a bare False.

    origin=...: core's plugin-origin path (run_plugin_injection _dispatch_plugin_origin_injection):
    session_key and origin are exclusive; a chat with no committed human message is refused
    synchronously (False, ``admitted=False``); otherwise the SUPPLIED origin is authorized
    against the allowlist, never the stored route. ``origin_support=False`` models a core
    older than inject_message(origin=...).
    """

    def __init__(self, home, mode="async", *, admitted=True, allowlist=(OWNER,), origin_support=True):
        self.home = home
        self.mode = mode
        self.admitted = admitted
        self.allowlist = set(allowlist)
        self.origin_support = origin_support
        self.delivered = []
        self.denied = []
        self.origins = []

    def _gateway_injection_allowed(self):
        return True

    def inject_message(self, content, role="user", *, session_key=None, origin=None):
        if origin is not None:
            if not self.origin_support:
                raise TypeError("inject_message() got an unexpected keyword argument 'origin'")
            if session_key:
                return False  # "pass session_key or origin, not both"
            self.origins.append(dict(origin))
            if not self.admitted:
                return False  # "a plugin can continue a chat, not open one"
            key = f"agent:main:{origin['platform']}:dm:{origin['chat_id']}"
            if origin.get("thread_id"):  # build_session_key: a DM topic keys on chat + thread
                key += f":{origin['thread_id']}"
            if str(origin.get("user_id") or "") in self.allowlist:
                self.delivered.append({"content": content, "session_key": key})
            else:
                self.denied.append(key)
            return True
        if self.mode == "raise":
            raise PermissionError(DENIED_LOG)
        if self.mode == "false":
            return False
        # Queued: the plugin already has its True. Dispatch decides later.
        if _stored_origin(self.home).get("user_id"):
            self.delivered.append({"content": content, "session_key": session_key})
        else:
            self.denied.append(session_key)  # gateway.log: "... denied ...", "... not routed"
        return True


def _run(adapter, mod):
    asyncio.run(_deliver_and_settle(adapter, mod, _dm()))


def _notices(adapter):
    return [p for s, p in adapter._nc.published if s == NOTICE]


def _assert_no_false_injected(adapter, core):
    """Every `injected` receipt matches a real delivery: a live frame core actually
    routed, or a session-mode dispatch. A frame core denied never counts."""
    injected = [r for r in _receipts(adapter) if r.get("delivery") == "injected"]
    assert len(injected) == len(core.delivered) + len(adapter.handled_events), (
        f"false injected receipt: {len(injected)} receipts, {len(core.delivered)} live deliveries, "
        f"{len(adapter.handled_events)} session dispatches, core denied {len(core.denied)}"
    )


def test_the_incident_route_is_delivered_live_through_the_dm_owner_origin(tmp_path, monkeypatch):
    """"""
    home = _home(tmp_path, monkeypatch, _origin(None, user_name=None, chat_name=None))
    core = AuthzCore(home)
    mod, adapter, _ = _adapter(ctx=core)
    assert adapter._live_route_denied() is True

    _run(adapter, mod)

    assert core.denied == [], "plugin handed core a frame its authorization denies"
    assert [d["session_key"] for d in core.delivered] == [LIVE_KEY], "not delivered into the live session"
    (origin,) = core.origins
    assert origin["user_id"] == OWNER and origin["chat_id"] == OWNER and "profile" not in origin
    assert adapter.handled_events == [], "a delivered DM must not also take the fallback"
    _assert_no_false_injected(adapter, core)
    assert _notices(adapter) == []


@pytest.mark.parametrize(
    "core_kw,why",
    [({"admitted": False}, "no committed human message"), ({"origin_support": False}, "core without origin=")],
)
def test_an_origin_the_core_refuses_falls_back_with_notice(tmp_path, monkeypatch, core_kw, why):
    home = _home(tmp_path, monkeypatch, _origin(None))
    core = AuthzCore(home, **core_kw)
    mod, adapter, _ = _adapter(ctx=core)
    adapter._started_mono -= adapter._hold_startup_window_s + 1

    _run(adapter, mod)

    assert core.delivered == [] and core.denied == [], why
    assert len(adapter.handled_events) == 1, f"no fallback ({why})"
    _assert_no_false_injected(adapter, core)
    (notice,) = _notices(adapter)
    assert notice["reason"] == "live_refused"


@pytest.mark.parametrize(
    "origin",
    [
        {"platform": "discord", "chat_id": "123", "chat_type": "dm", "user_id": None},  # chat id is not the user
        {"platform": "telegram", "chat_id": "-1001234", "chat_type": "dm", "user_id": None},  # not a private chat
        {"platform": "telegram", "chat_id": "abc", "chat_type": "dm", "user_id": None},
    ],
    ids=["discord-dm", "negative-chat-id", "non-numeric-chat-id"],
)
def test_a_userless_route_the_plugin_cannot_repair_is_refused_and_falls_back(tmp_path, monkeypatch, origin):
    home = _home(tmp_path, monkeypatch, origin)
    core = AuthzCore(home)
    mod, adapter, _ = _adapter(ctx=core)

    _run(adapter, mod)

    assert core.origins == [] and core.denied == [], "no origin repair outside a Telegram private chat"
    assert len(adapter.handled_events) == 1
    _assert_no_false_injected(adapter, core)
    (notice,) = _notices(adapter)
    assert notice["reason"] == "live_refused"


def test_route_with_user_id_still_delivers_live(tmp_path, monkeypatch):
    """"""
    home = _home(tmp_path, monkeypatch, _origin(OWNER))
    core = AuthzCore(home)
    mod, adapter, _ = _adapter(ctx=core)

    _run(adapter, mod)

    assert len(core.delivered) == 1 and core.denied == []
    assert adapter.handled_events == []
    _assert_no_false_injected(adapter, core)
    assert _notices(adapter) == []


@pytest.mark.parametrize("mode", ["raise", "false"])
def test_synchronous_authorization_refusal_falls_back_with_notice(tmp_path, monkeypatch, mode):
    """A core that refuses synchronously (raised or a bare False, outside the startup
    window) is never receipted as injected either."""
    home = _home(tmp_path, monkeypatch, _origin(OWNER))
    core = AuthzCore(home, mode=mode)
    mod, adapter, _ = _adapter(ctx=core)
    adapter._started_mono -= adapter._hold_startup_window_s + 1

    _run(adapter, mod)

    assert core.delivered == []
    assert len(adapter.handled_events) == 1
    _assert_no_false_injected(adapter, core)
    (notice,) = _notices(adapter)
    assert notice["reason"] == "live_refused"


def test_legacy_sessions_json_route_without_user_id_is_refused(tmp_path, monkeypatch):
    """A home whose state.db holds no routing index: the sessions.json mirror answers."""
    home = tmp_path
    (home / "sessions").mkdir()
    entry = {"session_key": LIVE_KEY, "session_id": SID, "origin": _origin(None)}
    (home / "sessions" / "sessions.json").write_text(json.dumps({LIVE_KEY: entry}))
    monkeypatch.setenv("HERMES_HOME", str(home))
    _, adapter, _ = _adapter()

    assert adapter._live_route_denied() is True


@pytest.mark.parametrize(
    "origin,denied",
    [
        (_origin(None), True),
        (_origin(""), True),
        ({"platform": "telegram", "chat_id": OWNER, "chat_type": "dm"}, True),  # key absent
        (_origin(OWNER), False),
        (_origin(None, chat_type="group"), False),  # chat-scoped grants need no user_id
        (_origin(None, chat_type="channel"), False),
        (_origin(None, chat_type="forum"), False),
        (_origin(None, is_bot=True), False),  # allow_bots grants need no user_id
        (_origin(None, platform="local"), False),  # local sessions authorize elsewhere
        (_origin(None, platform="webhook"), False),  # HMAC-verified, no human sender
        (_origin(None, platform="some_plugin_platform"), False),  # may be trusted_inbound
        (_origin(None, delivered_via_upstream_relay=True), False),  # relay re-pins the source
        (None, False),
        ("not a dict", False),
    ],
)
def test_origin_denied_by_core_authz_is_narrow(origin, denied):
    """Only a shape core DEFINITELY denies answers True; anything a grant without a
    user_id could still admit is "cannot tell" and injection is attempted as before."""
    mod, _ = _load_adapter_module()
    assert mod._route_authz is not None, "route_authz.py never reached the adapter"
    assert mod._route_authz.origin_denied_by_core_authz(origin) is denied


def test_unreadable_store_is_cannot_tell(tmp_path, monkeypatch):
    (tmp_path / "state.db").write_bytes(b"not a sqlite file")
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    _, adapter, _ = _adapter()
    assert adapter._live_route_denied() is False


def test_status_reports_the_route_authorization(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch, _origin(None))
    _, adapter, _ = _adapter()
    assert adapter._live_route_denied() is True
    assert adapter.status()["live_route_denied"] is True


@pytest.mark.parametrize(
    "origin,want_user",
    [
        (_origin(None), OWNER),
        (_origin(""), OWNER),
        (_origin(OWNER), None),  # core authorizes the stored route already: nothing to repair
        (_origin(None, chat_type="group"), None),
        (_origin(None, platform="discord"), None),
        (_origin(None, chat_id="-100123"), None),
        (_origin(None, chat_id="0123"), None),
        (_origin(None, chat_id=""), None),
        (None, None),
    ],
)
def test_owner_origin_is_telegram_private_chats_only(origin, want_user):
    mod, _ = _load_adapter_module()
    out = mod._route_authz.owner_origin(origin)
    if want_user is None:
        assert out is None
    else:
        assert out["user_id"] == want_user and "profile" not in out
        assert {k: v for k, v in out.items() if k != "user_id"} == {
            k: v for k, v in origin.items() if k not in ("user_id", "profile")
        }, "nothing but user_id (and the dropped profile) may change"


def test_a_dm_topic_route_keeps_its_thread_through_the_owner_origin(tmp_path, monkeypatch):
    """"""
    topic_key = f"{LIVE_KEY}:77"
    home = _home(tmp_path, monkeypatch, _origin(None, thread_id="77", chat_topic=None))
    core = AuthzCore(home)
    mod, adapter, _ = _adapter(ctx=core)

    _run(adapter, mod)

    assert [d["session_key"] for d in core.delivered] == [topic_key]
    assert core.origins[0]["thread_id"] == "77"


def test_an_origin_refusal_during_startup_is_held_not_fallen_back(tmp_path, monkeypatch):
    """"""
    home = _home(tmp_path, monkeypatch, _origin(None))
    core = AuthzCore(home, admitted=False)
    mod, adapter, _ = _adapter(ctx=core)
    adapter._hold_max_age_s = 0.05
    adapter._hold_backoff_first_s = 0.01
    adapter._hold_backoff_max_s = 0.02

    _run(adapter, mod)

    assert adapter._counters.get("live_held", 0) >= 1, "an in-window origin refusal must be held first"
    assert core.delivered == []
    _assert_no_false_injected(adapter, core)


def test_owner_origin_rejects_non_ascii_digits():
    mod, _ = _load_adapter_module()
    assert mod._route_authz.owner_origin(_origin(None, chat_id="\u0663\u0664\u0665")) is None  # Arabic-Indic digits
