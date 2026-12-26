"""the live-session pre-check must read the session
authority's own durable state, not the legacy sessions.json mirror.
"""

import asyncio
import json
import os
import sqlite3
import time

from test_delivery import LIVE_KEY, SELF, _adapter
from test_live_hold_during_restore import RestoringCtx, _dm

NOTICE = f"agents.{SELF}.dm.bridge.delivery-held"
OLD_SID = "20261108_085303_97a3a046"
SID = "20261113_085429_11312327"


def _human_admission(sid, seq, *, provenance=True):
    envelope = {"source": {"platform": "telegram", "chat_id": "1"}, "route": LIVE_KEY}
    if provenance:
        envelope["provenance"] = {"connector": "telegram"}
    return (seq, f"adm-{seq}", sid, json.dumps({"text": "redacted", "native_text_v1": envelope}))


def _authority_home(tmp_path, monkeypatch, *, admissions=(), entry_extra=None, routed=True, epoch=True):
    home = tmp_path
    (home / "sessions").mkdir()
    entry = {
        "session_key": LIVE_KEY,
        "session_id": SID,
        "platform": "telegram",
        # user_id: core's authorization denies a stored DM origin without one.
        "origin": {"platform": "telegram", "chat_id": "1", "chat_type": "dm", "user_id": "1"},
        "suspended": False,
        "is_fresh_reset": False,
    }
    entry.update(entry_extra or {})
    con = sqlite3.connect(home / "state.db")
    con.executescript(
        """
        CREATE TABLE sessions (id TEXT PRIMARY KEY, source TEXT, parent_session_id TEXT,
                               end_reason TEXT, ended_at REAL, model_config TEXT);
        CREATE TABLE gateway_routing (scope TEXT NOT NULL DEFAULT '', session_key TEXT NOT NULL,
                                      entry_json TEXT NOT NULL, updated_at REAL NOT NULL,
                                      PRIMARY KEY (scope, session_key));
        CREATE TABLE session_admissions (seq INTEGER PRIMARY KEY AUTOINCREMENT, admission_id TEXT,
                                         target_session_id TEXT, payload_json TEXT);
        CREATE TABLE runtime_epoch (singleton INTEGER PRIMARY KEY, epoch INTEGER, instance_id TEXT);
        """
    )
    con.execute(
        "INSERT INTO sessions VALUES (?, 'telegram', NULL, 'session_reset', 1, NULL)",
        (OLD_SID,),
    )
    con.execute(
        "INSERT INTO sessions VALUES (?, 'telegram', ?, NULL, NULL, ?)",
        (SID, OLD_SID, json.dumps({"_reset_from": OLD_SID})),
    )
    scope = str((home / "sessions").resolve())
    con.execute("INSERT INTO gateway_routing VALUES (?, 'agent:main:a2a:dm:other', '{}', 1)", (scope,))
    if routed:
        con.execute("INSERT INTO gateway_routing VALUES (?, ?, ?, 1)", (scope, LIVE_KEY, json.dumps(entry)))
    # The OLD conversation had human turns: they must not count for the reset route.
    con.execute("INSERT INTO session_admissions VALUES (?, ?, ?, ?)", _human_admission(OLD_SID, 1))
    con.executemany("INSERT INTO session_admissions VALUES (?, ?, ?, ?)", admissions)
    if epoch:
        con.execute("INSERT INTO runtime_epoch VALUES (1, 78, 'x')")
    con.commit()
    con.close()
    # The stale legacy mirror: same entry, two days older than state.db.
    index = home / "sessions" / "sessions.json"
    index.write_text(json.dumps({LIVE_KEY: entry}))
    old = time.time() - 2 * 24 * 3600
    os.utime(index, (old, old))
    monkeypatch.setenv("HERMES_HOME", str(home))
    return home


def _send_dm(adapter, mod, mid):
    async def go():
        await _dm(adapter, mod, mid=mid)
        if adapter._hold_task is not None:
            await asyncio.wait_for(adapter._hold_task, timeout=5)
        while adapter._receipt_tasks or adapter._hold_evict_tasks:
            await asyncio.gather(*list(adapter._receipt_tasks), *list(adapter._hold_evict_tasks))

    asyncio.run(go())


def _notices(adapter):
    return [p for s, p in adapter._nc.published if s == NOTICE]


def test_stale_mirror_and_not_found_route_is_no_live_session_and_notifies(tmp_path, monkeypatch):
    """"""
    _authority_home(tmp_path, monkeypatch)
    mod, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))

    assert adapter._live_session_known() is False
    _send_dm(adapter, mod, "nats-23a")

    assert adapter._plugin_ctx.injected == [], "doomed inject counted as delivered"
    assert len(adapter.handled_events) == 1, "DM was not routed to the session-mode fallback"
    (notice,) = _notices(adapter)
    assert notice["reason"] == "no_live_session" and notice["count"] == 1


def test_stale_mirror_and_valid_binding_still_delivers_live(tmp_path, monkeypatch):
    """No false fallback: the same stale mirror, but the route's owner holds a
    committed human admission with provenance → injected live, no notice."""
    _authority_home(tmp_path, monkeypatch, admissions=[_human_admission(SID, 2)])
    mod, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))

    assert adapter._live_session_known() is True
    _send_dm(adapter, mod, "nats-23b")

    assert len(adapter._plugin_ctx.injected) == 1
    assert adapter._plugin_ctx.injected[0]["session_key"] == LIVE_KEY
    assert adapter.handled_events == []
    assert _notices(adapter) == []


def test_admissions_without_a_provenance_envelope_are_cannot_tell(tmp_path, monkeypatch):
    """False is reserved for a route with NO admission. A last
    native_text_v1 without provenance is something core refuses, but a renamed
    provenance key would look identical, so the mirror answers cannot tell."""
    _authority_home(
        tmp_path,
        monkeypatch,
        admissions=[_human_admission(SID, 2), _human_admission(SID, 3, provenance=False)],
    )
    _, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
    assert adapter._live_session_known() is None


def test_renamed_payload_key_is_cannot_tell_not_refused(tmp_path, monkeypatch):
    """"""
    payload = json.dumps({"text": "redacted", "native_text_v2": {"provenance": {"connector": "telegram"}}})
    _authority_home(tmp_path, monkeypatch, admissions=[(2, "adm-2", SID, payload)])
    mod, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
    assert adapter._live_session_known() is None
    _send_dm(adapter, mod, "nats-23d")
    assert len(adapter._plugin_ctx.injected) == 1
    assert _notices(adapter) == []


def _edit(home, sql, params=()):
    con = sqlite3.connect(home / "state.db")
    con.execute(sql, params)
    con.commit()
    con.close()


def _set_entry(home, **changes):
    con = sqlite3.connect(home / "state.db")
    entry = json.loads(
        con.execute("SELECT entry_json FROM gateway_routing WHERE session_key = ?", (LIVE_KEY,)).fetchone()[0]
    )
    for k, v in changes.items():
        if v is _DROP:
            entry.pop(k, None)
        else:
            entry[k] = v
    con.execute("UPDATE gateway_routing SET entry_json = ? WHERE session_key = ?", (json.dumps(entry), LIVE_KEY))
    con.commit()
    con.close()


_DROP = object()


def test_local_route_is_admissible_without_admissions(tmp_path, monkeypatch):
    """"""
    home = _authority_home(tmp_path, monkeypatch)
    _set_entry(home, platform="local", origin={"platform": "local", "chat_id": "tui-1"})
    _, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
    assert adapter._live_session_known() is True


def test_custom_sessions_dir_uses_the_legacy_mirror(tmp_path, monkeypatch):
    """No routing rows in THIS home's scope (a custom sessions_dir writes another scope)
    is not "key absent": the legacy mirror decides, so healthy DMs still go live."""
    home = _authority_home(tmp_path, monkeypatch)
    _edit(home, "UPDATE gateway_routing SET scope = '/elsewhere/sessions'")
    index = home / "sessions" / "sessions.json"
    now = time.time() + 60
    os.utime(index, (now, now))  # a maintained mirror holding the key
    mod, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
    assert adapter._live_session_known() is True
    _send_dm(adapter, mod, "nats-23e")
    assert len(adapter._plugin_ctx.injected) == 1


def test_routed_session_without_a_store_row_is_refused(tmp_path, monkeypatch):
    """The window through the durable index: the routing entry names a session id
    whose sessions row does not exist yet."""
    home = _authority_home(tmp_path, monkeypatch, admissions=[_human_admission(SID, 2)])
    _set_entry(home, session_id="20261117_000000_notyet")
    _, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
    assert adapter._live_session_known() is False


def test_routing_entry_without_origin_is_refused(tmp_path, monkeypatch):
    """_dispatch_plugin_message_injection returns False for an entry whose origin is not
    a dict (SessionEntry.from_dict drops it): a silent "not routed" after True."""
    for i, origin in enumerate((_DROP, None, "telegram")):
        home = tmp_path / str(i)
        home.mkdir()
        _authority_home(home, monkeypatch, admissions=[_human_admission(SID, 2)])
        _set_entry(home, origin=origin)
        _, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
        assert adapter._live_session_known() is False, origin


def test_fork_child_of_a_compressed_parent_is_its_own_owner(tmp_path, monkeypatch):
    """A branch child is its own conversation (hermes_state_messages._is_explicit_fork_child_row):
    its compressed parent's admissions do not make it admissible."""
    home = _authority_home(tmp_path, monkeypatch, admissions=[_human_admission(OLD_SID, 2)])
    _edit(home, "UPDATE sessions SET end_reason = 'compression' WHERE id = ?", (OLD_SID,))
    _edit(home, "UPDATE sessions SET model_config = ? WHERE id = ?", (json.dumps({"_branched_from": OLD_SID}), SID))
    _, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
    assert adapter._live_session_known() is False


def test_only_a_compression_ended_parent_is_an_ancestor(tmp_path, monkeypatch):
    """A plain parent link (no fork marker) to a parent that ended by reset is not a
    compression continuation: the parent's admissions do not count."""
    home = _authority_home(tmp_path, monkeypatch, admissions=[_human_admission(OLD_SID, 2)])
    _edit(home, "UPDATE sessions SET model_config = NULL WHERE id = ?", (SID,))
    _, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
    assert adapter._live_session_known() is False
    _edit(home, "UPDATE sessions SET end_reason = 'compression' WHERE id = ?", (OLD_SID,))
    assert adapter._live_session_known() is True


def test_compression_ancestor_admission_counts(tmp_path, monkeypatch):
    """The FIFO identity is the root of the compression lineage: a compressed
    continuation with no admissions of its own is admissible via its root."""
    home = _authority_home(tmp_path, monkeypatch, admissions=[_human_admission(SID, 2)])
    con = sqlite3.connect(home / "state.db")
    con.execute("UPDATE sessions SET end_reason = 'compression' WHERE id = ?", (SID,))
    con.execute("INSERT INTO sessions VALUES ('tip', 'telegram', ?, NULL, NULL, NULL)", (SID,))
    scope = str((home / "sessions").resolve())
    entry = json.loads(
        con.execute("SELECT entry_json FROM gateway_routing WHERE session_key = ?", (LIVE_KEY,)).fetchone()[0]
    )
    entry["session_id"] = "tip"
    con.execute(
        "UPDATE gateway_routing SET entry_json = ? WHERE scope = ? AND session_key = ?",
        (json.dumps(entry), scope, LIVE_KEY),
    )
    con.commit()
    con.close()
    _, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
    assert adapter._live_session_known() is True


def test_durable_index_decides_absent_and_suspended(tmp_path, monkeypatch):
    """_owner's not_found from the durable routing row, whatever the stale mirror says."""
    (tmp_path / "a").mkdir()
    _authority_home(tmp_path / "a", monkeypatch, routed=False)
    _, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
    assert adapter._live_session_known() is False
    (tmp_path / "b").mkdir()
    _authority_home(tmp_path / "b", monkeypatch, admissions=[_human_admission(SID, 2)], entry_extra={"suspended": True})
    _, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
    assert adapter._live_session_known() is False


def test_store_without_session_authority_keeps_row_semantics(tmp_path, monkeypatch):
    """No runtime_epoch row: no authority ever ran on this store, so there is no
    FIFO to mirror; an existing session row stays admissible."""
    _authority_home(tmp_path, monkeypatch, epoch=False)
    _, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
    assert adapter._live_session_known() is True


def test_locked_state_db_is_cannot_tell(tmp_path, monkeypatch):
    """A store locked by a writer (rollback journal, exclusive lock) cannot be read:
    cannot tell, so live injection is still attempted, never a mass fallback. The
    mirror here is FRESH and lacks the key, so falling through to it would refuse
    (and wait on the lock a second time): a busy store answers None directly, fast."""
    home = _authority_home(tmp_path, monkeypatch)
    index = home / "sessions" / "sessions.json"
    index.write_text(json.dumps({"agent:main:a2a:dm:other": {}}))
    locker = sqlite3.connect(home / "state.db", isolation_level=None)
    locker.execute("BEGIN EXCLUSIVE")
    try:
        mod, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
        started = time.monotonic()
        assert adapter._live_session_known() is None
        assert time.monotonic() - started < 0.8, "a busy store stalled the event loop"
        _send_dm(adapter, mod, "nats-23c")
        assert len(adapter._plugin_ctx.injected) == 1
        assert _notices(adapter) == []
    finally:
        locker.execute("ROLLBACK")
        locker.close()


def test_unreadable_state_db_is_cannot_tell(tmp_path, monkeypatch):
    """A truncated / non-SQLite state.db with the stale mirror: cannot tell."""
    home = _authority_home(tmp_path, monkeypatch)
    (home / "state.db").write_bytes(b"not a sqlite file at all")
    _, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
    assert adapter._live_session_known() is None


def test_unparseable_admission_payload_is_cannot_tell(tmp_path, monkeypatch):
    """A payload we cannot parse must not become a definite refusal."""
    _authority_home(tmp_path, monkeypatch, admissions=[(2, "adm-2", SID, "{not json")])
    _, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
    assert adapter._live_session_known() is None


def test_durable_read_failure_after_the_routing_row_is_cannot_tell(tmp_path, monkeypatch):
    """Once the durable index answered, a later failure (malformed routing JSON, a
    sessions table without the lineage columns) is cannot tell, not a refusal."""
    home = _authority_home(tmp_path, monkeypatch, admissions=[_human_admission(SID, 2)])
    con = sqlite3.connect(home / "state.db")
    con.execute("UPDATE gateway_routing SET entry_json = '{not json' WHERE session_key = ?", (LIVE_KEY,))
    con.commit()
    con.close()
    _, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
    assert adapter._live_session_known() is None

    (tmp_path / "older").mkdir()
    home = _authority_home(tmp_path / "older", monkeypatch, admissions=[_human_admission(SID, 2)])
    con = sqlite3.connect(home / "state.db")
    con.execute("ALTER TABLE sessions DROP COLUMN model_config")
    con.commit()
    con.close()
    _, adapter, _ = _adapter(ctx=RestoringCtx(refusals=0))
    assert adapter._live_session_known() is None
