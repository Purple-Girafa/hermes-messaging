"""the outbound correlation table behind
``dm_default: session``.

Every DM, reply or ask that the agent sends FROM its live (Telegram) session
records its correlation ids per peer; an inbound DM from that same peer citing
one of them (``in_reply_to`` = a sent msg_id, ``ask_id`` = a sent ask,
``context_id`` = a sent context) goes back to the live session. The table is
persisted (a gateway restart must not lose the answer the owner asked for in
Telegram), small, 0600, with a 24 h TTL.
"""

from __future__ import annotations

import json
import os
import stat

import reply_correlation as RC

A, B = "bot-mira", "cygnus"


def _store(tmp_path):
    s = RC.CorrelationStore(tmp_path / RC.STATE_FILE)
    assert s.load(0.0) == []
    return s


def test_each_kind_matches_only_its_own_field_and_only_for_its_peer(tmp_path):
    s = _store(tmp_path)
    s.record(A, msg_id="msg-1", context_id="ctx-1", ask_id="ask-1", now=100.0)
    assert s.match(A, in_reply_to="msg-1", now=101.0)
    assert s.match(A, ask_id="ask-1", now=101.0)
    assert s.match(A, context_id="ctx-1", now=101.0)
    assert not s.match(A, in_reply_to="ctx-1", now=101.0)  # kinds never cross
    assert not s.match(A, context_id="msg-1", now=101.0)
    assert not s.match(B, in_reply_to="msg-1", now=101.0)  # another peer never uses A's ids
    assert not s.match(A, now=101.0)
    assert not s.match(A, in_reply_to="msg-unknown", now=101.0)


def test_the_origin_is_returned_and_live_wins(tmp_path):
    s = _store(tmp_path)
    s.record(A, msg_id="msg-s", context_id="ctx-shared", origin="session", now=100.0)
    s.record(A, msg_id="msg-l", origin="live", now=100.0)
    assert s.match(A, in_reply_to="msg-s", now=101.0) == "session"
    assert s.match(A, in_reply_to="msg-l", now=101.0) == "live"
    assert s.match(A, in_reply_to="msg-s", context_id="ctx-shared", now=101.0) == "session"
    s.record(A, context_id="ctx-shared", origin="live", now=102.0)
    assert s.match(A, in_reply_to="msg-s", context_id="ctx-shared", now=103.0) == "live"  # live wins
    s.record(A, context_id="ctx-shared", origin="session", now=104.0)
    assert s.match(A, context_id="ctx-shared", now=105.0) == "live"  # never downgraded
    s.record(A, msg_id="x", origin="telegram", now=106.0)  # unknown origin: ignored
    assert s.match(A, in_reply_to="x", now=107.0) is None


def test_a_session_flood_never_evicts_live_entries(tmp_path):
    s = _store(tmp_path)
    s.record(A, msg_id="msg-live-1", origin="live", now=100.0)
    for i in range(RC.MAX_ENTRIES + 50):
        s.record(A, msg_id=f"msg-sess-{i}", origin="session", now=101.0 + i)
    assert s.match(A, in_reply_to="msg-live-1", now=1000.0) == "live"
    assert s.match(A, in_reply_to="msg-sess-0", now=1000.0) is None  # the session cap applies


def test_a_planted_temp_file_is_not_reused(tmp_path):
    s = _store(tmp_path)
    path = tmp_path / RC.STATE_FILE
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text("planted")
    os.chmod(tmp, 0o644)
    s.record(A, msg_id="msg-1", now=100.0)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert not tmp.exists()
    assert json.loads(path.read_text())["entries"][0][:3] == [A, "msg", "msg-1"]


def test_entries_expire_after_the_ttl(tmp_path):
    s = _store(tmp_path)
    s.record(A, msg_id="msg-1", now=100.0)
    assert s.match(A, in_reply_to="msg-1", now=99.0 + RC.TTL_S)
    assert not s.match(A, in_reply_to="msg-1", now=101.0 + RC.TTL_S)


def test_the_table_is_capped_oldest_first(tmp_path):
    s = _store(tmp_path)
    for i in range(RC.MAX_ENTRIES + 5):
        s.record(A, msg_id=f"msg-{i}", now=100.0 + i)
    assert len(s) == RC.MAX_ENTRIES
    assert not s.match(A, in_reply_to="msg-0", now=1000.0)
    assert s.match(A, in_reply_to=f"msg-{RC.MAX_ENTRIES + 4}", now=1000.0)


def test_malformed_ids_and_peers_are_never_recorded_or_matched(tmp_path):
    s = _store(tmp_path)
    s.record("bad peer!", msg_id="msg-1", now=100.0)
    s.record(A, msg_id="has space", context_id="x" * 200, ask_id="", now=100.0)
    assert len(s) == 0
    assert not s.match(A, in_reply_to="has space", now=101.0)
    assert not s.match(A, in_reply_to=None, ask_id=5, now=101.0)


def test_persisted_across_a_restart_with_mode_0600(tmp_path):
    s = _store(tmp_path)
    s.record(A, msg_id="msg-1", context_id="ctx-1", now=100.0)
    path = tmp_path / RC.STATE_FILE
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    again = RC.CorrelationStore(path)  # a new gateway process, same state dir
    assert again.load(200.0) == []
    assert again.match(A, in_reply_to="msg-1", now=200.0)
    assert again.match(A, context_id="ctx-1", now=200.0)
    assert not again.match(A, in_reply_to="msg-1", now=101.0 + RC.TTL_S)  # TTL survives the reload


def test_a_loose_file_mode_is_ignored_on_load(tmp_path):
    s = _store(tmp_path)
    s.record(A, msg_id="msg-1", now=100.0)
    path = tmp_path / RC.STATE_FILE
    os.chmod(path, 0o644)
    again = RC.CorrelationStore(path)
    warnings = again.load(200.0)
    assert warnings and "mode" in warnings[0]
    assert not again.match(A, in_reply_to="msg-1", now=200.0)


def test_bad_json_and_bad_rows_are_ignored(tmp_path):
    path = tmp_path / RC.STATE_FILE
    path.write_text("{not json")
    os.chmod(path, 0o600)
    s = RC.CorrelationStore(path)
    assert s.load(200.0)
    assert len(s) == 0
    path.write_text(
        json.dumps(
            {
                "v": 1,
                "entries": [
                    [A, "msg", "msg-ok", 150.0, "live"],
                    [A, "nope", "x", 150.0, "live"],
                    [A, "msg", "msg-old-shape", 150.0],
                    [A, "msg", "bad-origin", 150.0, "telegram"],
                    ["bad peer", "msg", "m", 150.0, "live"],
                    [A, "msg", "has space", 150.0, "live"],
                    [A, "ctx", "c", "not a number", "live"],
                    "junk",
                ],
            }
        )
    )
    os.chmod(path, 0o600)
    s = RC.CorrelationStore(path)
    s.load(200.0)
    assert len(s) == 1 and s.match(A, in_reply_to="msg-ok", now=200.0) == "live"


def test_a_symlinked_file_is_not_followed(tmp_path):
    real = tmp_path / "elsewhere.json"
    real.write_text(json.dumps({"v": 1, "entries": [[A, "msg", "msg-1", 150.0, "live"]]}))
    os.chmod(real, 0o600)
    (tmp_path / RC.STATE_FILE).symlink_to(real)
    s = RC.CorrelationStore(tmp_path / RC.STATE_FILE)
    assert s.load(200.0)
    assert not s.match(A, in_reply_to="msg-1", now=200.0)


def test_no_path_means_memory_only(tmp_path):
    s = RC.CorrelationStore(None)
    s.record(A, msg_id="msg-1", now=100.0)
    assert s.match(A, in_reply_to="msg-1", now=101.0)
