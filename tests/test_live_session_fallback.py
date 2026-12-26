"""A live DM must never be dropped because the
live session does not exist yet.
"""

import asyncio
import json
import logging
import sqlite3

from test_delivery import LIVE_KEY, SELF, _adapter, _deliver


def _vanish_live_key(tmp_path, monkeypatch, *, state_db=False):
    """Sessions index exists but does NOT contain LIVE_KEY (post-/new window)."""
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    (sessions / "sessions.json").write_text(json.dumps({"agent:main:telegram:dm:other": {}}))
    if state_db:
        (tmp_path / "state.db").write_text("x")  # fresh mirror: not stale, authoritative
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))


DM = {"text": "reset-race ping", "id": "nats-rr1", "context_id": "bot-zeta"}


def test_reset_race_dm_lands_in_new_session(tmp_path, monkeypatch):
    """The core of unknown live key + accepting inject_message must NOT
    count as delivery; the DM falls back to the session path (new session)."""
    _vanish_live_key(tmp_path, monkeypatch)
    mod, adapter, _ = _adapter()
    ctx = adapter._plugin_ctx

    _deliver(adapter, mod, f"agents.bot-zeta.dm.{SELF}.comms", dict(DM))

    assert ctx.injected == [], "injected into a session the gateway does not have"
    assert len(adapter.handled_events) == 1, "DM was dropped instead of routed to a new session"
    assert adapter._counters.get("live_refused", 0) == 1


def test_known_live_session_still_injects(tmp_path, monkeypatch):
    """Control: key present in the index → live delivery unchanged."""
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    (sessions / "sessions.json").write_text(json.dumps({LIVE_KEY: {}}))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    mod, adapter, _ = _adapter()

    _deliver(adapter, mod, f"agents.bot-zeta.dm.{SELF}.comms", dict(DM))

    assert len(adapter._plugin_ctx.injected) == 1
    assert adapter._plugin_ctx.injected[0]["session_key"] == LIVE_KEY
    assert adapter.handled_events == []
    assert adapter._counters.get("live_refused", 0) == 0


def test_unknown_index_shape_still_attempts_inject(tmp_path, monkeypatch):
    """Cannot tell ≠ missing: a stale/absent mirror must not mass-fallback
    healthy live delivery (that would double-route every message)."""
    # no sessions/ dir at all -> _live_session_known() is None
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    mod, adapter, _ = _adapter()

    _deliver(adapter, mod, f"agents.bot-zeta.dm.{SELF}.comms", dict(DM))

    assert len(adapter._plugin_ctx.injected) == 1


def test_service_event_falls_back_like_a_dm(tmp_path, monkeypatch):
    """alerts.* on a live route takes the same pre-check: dead session →
    session-mode dispatch, not a swallowed True."""
    _vanish_live_key(tmp_path, monkeypatch, state_db=True)
    mod, adapter, _ = _adapter()
    from test_delivery import FakeMsg

    # _on_route_message re-classifies against the adapter's table: replace the
    # default drop entry with a live one so the non-session live path is hit.
    adapter._routes = [r for r in adapter._routes if r.subject != "alerts.firing"]
    adapter._routes.append(mod.Route("alerts.firing", "live"))

    asyncio.run(
        adapter._on_route_message(mod.Route("alerts.firing", "live"), FakeMsg("alerts.firing", {"text": "disk full"}))
    )
    assert adapter._plugin_ctx.injected == []
    assert adapter._counters.get("live_refused", 0) == 1
    # Alerts take the non-session fallback chain: kanban bridge first, then
    # session dispatch. Either is delivery; a swallowed inject-True is not.
    assert adapter._kanban_bridge.calls or len(adapter.handled_events) == 1, (
        "alert was neither bridged nor dispatched — lost"
    )


def test_drop_fallback_logs_subject_and_message_id(tmp_path, monkeypatch, caplog):
    """Acceptance: when the fallback really drops, one WARNING names the
    subject and message_id, and live_refused counts it."""
    _vanish_live_key(tmp_path, monkeypatch)
    mod, adapter, _ = _adapter(extra={"fallback_mode": "drop"})

    with caplog.at_level(logging.WARNING, logger="adapter"):
        _deliver(
            adapter,
            mod,
            f"agents.bot-zeta.dm.{SELF}.comms",
            {"text": "gone", "id": "nats-rr4", "context_id": "bot-zeta"},
        )

    assert adapter._plugin_ctx.injected == []
    assert adapter.handled_events == []
    assert adapter._counters.get("live_refused", 0) == 1
    joined = "\n".join(r.getMessage() for r in caplog.records)
    assert "agents.bot-zeta.dm.pegasus.comms" in joined
    assert "nats-rr4" in joined


def test_digest_flush_requeues_when_live_session_vanished(tmp_path, monkeypatch):
    """Digest must not claim a flush into a dead session either: items go back
    to the queue for the next tick (digest is best-effort by design)."""
    _vanish_live_key(tmp_path, monkeypatch)
    mod, adapter, _ = _adapter()
    adapter._enqueue_digest({"subject": "agents.hermes.broadcast.news", "message_id": "nats-seed1"}, "seed item")
    assert adapter._digest.items, "seed did not reach the digest queue"

    assert asyncio.run(adapter._flush_digest()) is False, "claimed a flush into a dead session"
    assert adapter._digest.items, "items were dropped instead of requeued"


FRESH_SID = "20261102_095031_59cb4759"


def _post_new_home(tmp_path, monkeypatch, *, with_row=False, **entry_extra):
    """Index holds LIVE_KEY with a fresh session_id; state.db has the sessions
    table but (by default) no row for it yet — the pre-first-turn window."""
    (tmp_path / "sessions").mkdir()
    entry = {"session_id": FRESH_SID, "is_fresh_reset": True, "suspended": False}
    entry.update(entry_extra)
    (tmp_path / "sessions" / "sessions.json").write_text(json.dumps({LIVE_KEY: entry}))
    con = sqlite3.connect(tmp_path / "state.db")
    con.execute("CREATE TABLE sessions (id TEXT PRIMARY KEY)")
    if with_row:
        con.execute("INSERT INTO sessions VALUES (?)", (FRESH_SID,))
    con.commit()
    con.close()
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))


def test_real_post_new_shape_dm_lands_in_new_session(tmp_path, monkeypatch):
    """"""
    _post_new_home(tmp_path, monkeypatch)
    mod, adapter, _ = _adapter()

    _deliver(adapter, mod, f"agents.bot-zeta.dm.{SELF}.comms", dict(DM))

    assert adapter._plugin_ctx.injected == [], "admitted-then-refused: the exact loss this file is about"
    assert len(adapter.handled_events) == 1, "DM was dropped; session-mode fallback did not run"
    assert adapter._counters.get("live_refused", 0) == 1


def test_first_turn_committed_row_restores_live_delivery(tmp_path, monkeypatch):
    """Control: once the fresh session's first turn has committed its store row,
    the same key is admissible again and live injection proceeds."""
    _post_new_home(tmp_path, monkeypatch, with_row=True)
    mod, adapter, _ = _adapter()

    _deliver(adapter, mod, f"agents.bot-zeta.dm.{SELF}.comms", dict(DM))

    assert len(adapter._plugin_ctx.injected) == 1
    assert adapter._plugin_ctx.injected[0]["session_key"] == LIVE_KEY
    assert adapter._counters.get("live_refused", 0) == 0


def test_suspended_or_superseded_entry_refuses(tmp_path, monkeypatch):
    """_owner raises not_found on suspended entries and authorize raises
    session_superseded on superseded ones: both are doomed injects."""
    for flag in ("suspended", "superseded"):
        home = tmp_path / flag
        home.mkdir()
        _post_new_home(home, monkeypatch, with_row=True, **{flag: True})
        mod, adapter, _ = _adapter()

        _deliver(adapter, mod, f"agents.bot-zeta.dm.{SELF}.comms", dict(DM))

        assert adapter._plugin_ctx.injected == [], f"{flag} entry was still injected"
        assert len(adapter.handled_events) == 1, f"{flag} entry: no fallback delivery"


def test_unreadable_state_db_still_attempts_inject(tmp_path, monkeypatch):
    """A store we cannot query read-only (locked, truncated, WAL companions
    gone) is cannot-tell, not gone: injecting keeps today's behaviour, while a
    mass fallback would double-route every healthy live message."""
    _post_new_home(tmp_path, monkeypatch, with_row=True)
    mod, adapter, _ = _adapter()
    (tmp_path / "state.db").write_bytes(b"not a sqlite file at all")

    _deliver(adapter, mod, f"agents.bot-zeta.dm.{SELF}.comms", dict(DM))

    assert len(adapter._plugin_ctx.injected) == 1
