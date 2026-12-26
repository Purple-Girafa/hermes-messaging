"""D1: `nats_peers` — read-only fleet peer view.

  * hermes-messaging `adapter.py::_heartbeat_payload` —
    {v, type, ts, from, agent, timestamp} (+ auth/jwt_rotations in authentik mode)
  * the TypeScript plugin `payloads.ts::buildHeartbeatPayload` —
    the above PLUS version, agent_name, hostname, uptime_s, interval_ms, subscriptions
  * `schemas/nats/heartbeat.v1.json` — intentionally permissive; the
    approval-bridge emits a `{service}` tick on `bridge.heartbeat`, and
    `ts` may be an RFC3339 string OR a legacy unix int.

Two rules the tests enforce that the design depends on:

1. **Staleness is keyed on arrival time, never on the published `ts`.** A peer
   with clock skew would otherwise look fresh forever or stale forever, and this
   plugin has a whole lane about not trusting a peer's self-reported field.
2. **Nothing in the output may be key material.** `kid` and expiry are metadata;
   `xkey_pub` bytes and any seed-shaped string are not.
"""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import json
import re
import sys
import time
from pathlib import Path
from types import MethodType, SimpleNamespace

import pytest
from nats_cb_contract import assert_nats_cb

TEST_DIR = Path(__file__).resolve().parent
REPO = TEST_DIR.parent


def _find(filename: str) -> Path:
    """Dual-layout resolver: in a checkout the modules sit one level above
    `tests/`; in CI the verify job copies everything flat into /tmp/verify, where
    they sit BESIDE this file. A green checkout run proves nothing about the flat
    layout, so both must resolve here."""
    beside = TEST_DIR / filename
    return beside if beside.exists() else REPO / filename


def _load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, _find(filename))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


np = _load("nats_peers_under_test", "nats_peers.py")


# --------------------------------------------------------------------------
# Wire fixtures (copied from the two producers, not invented)
# --------------------------------------------------------------------------

PY_TS = "2026-11-05T23:40:00+00:00"


def py_heartbeat(agent: str, **extra) -> str:
    """Exactly what hermes-messaging publishes in static mode."""
    payload = {
        "v": 1,
        "type": "heartbeat",
        "ts": PY_TS,
        "from": agent,
        "agent": agent,
        "timestamp": PY_TS,
    }
    payload.update(extra)
    return json.dumps(payload)


def ts_heartbeat(agent: str) -> str:
    """Exactly what the TypeScript plugin publishes."""
    return json.dumps(
        {
            "v": 1,
            "type": "heartbeat",
            "ts": PY_TS,
            "from": agent,
            "version": "0.9.4",
            "agent_name": agent,
            "hostname": "lyra",
            "uptime_s": 12345,
            "interval_ms": 60000,
            "subscriptions": ["agents.lyra.dm.*.>"],
        }
    )


def bridge_heartbeat() -> str:
    """approval-bridge variant: `service`, no `from`, legacy int ts."""
    return json.dumps({"service": "approval-bridge", "ts": 1762386000})


# --------------------------------------------------------------------------
# 1. parse — permissive schema, honest about absent fields
# --------------------------------------------------------------------------


def test_parse_python_shape_reports_no_version():
    rec = np.parse_heartbeat("agents.hermes.heartbeat", py_heartbeat("hermes"))
    assert rec is not None
    assert rec["peer"] == "hermes"
    assert "kind" not in rec  # a row is an agent because its SUBJECT says so
    # The Python plugin publishes no runtime metadata. The view must say None,
    # not guess "unknown" or copy another producer's value.
    assert rec["version"] is None
    assert rec["hostname"] is None
    assert rec["uptime_s"] is None


def test_parse_ts_shape_carries_runtime_metadata():
    rec = np.parse_heartbeat("agents.lyra.heartbeat", ts_heartbeat("lyra"))
    assert rec["version"] == "0.9.4"
    assert rec["hostname"] == "lyra"
    assert rec["uptime_s"] == 12345
    assert rec["interval_ms"] == 60000
    assert rec["subscriptions_count"] == 1


def test_parse_bridge_service_tick_is_out_of_scope():
    """B4: this row used to be keyed by the body's `service`, which meant any
    publisher on any `.heartbeat` subject could invent names. A non-agent subject
    now yields no row at all."""
    assert np.parse_heartbeat("bridge.heartbeat", bridge_heartbeat()) is None
    assert np.parse_heartbeat("agents.x.heartbeat", bridge_heartbeat()) is not None  # subject wins


def test_parse_rejects_unattributable_frames():
    """Non-object JSON carries nothing attributable, and a subject that is not a
    heartbeat is not ours to record. A recognised `type` is NOT required: the
    subject is what NATS authorised, so a body-less tick on
    `agents.<peer>.heartbeat` is still liveness for that peer."""
    assert np.parse_heartbeat("agents.x.heartbeat", "not json") is None
    assert np.parse_heartbeat("agents.x.heartbeat", "[1,2,3]") is None
    assert np.parse_heartbeat("agents.x.dm.y.t", json.dumps({"v": 1})) is None
    # An unrecognised body on a heartbeat subject is attributable by subject...
    rec = np.parse_heartbeat("agents.x.heartbeat", json.dumps({"v": 1}))
    assert rec["peer"] == "x"
    # ...but the view must then invent nothing.
    store = np.PeerStore()
    store.record("agents.x.heartbeat", json.dumps({"v": 1}), now=1_000.0)
    out = np.build_peers_view(store, _Dir({}), _config(), now=1_010.0)
    assert "x" in out and "0.9.4" not in out


def test_parse_subject_identity_wins_over_payload_identity():
    """The subject is what NATS authorised; a payload claim cannot rename a peer."""
    rec = np.parse_heartbeat("agents.mallory.heartbeat", py_heartbeat("pegasus"))
    assert rec["peer"] == "mallory"
    assert rec["claimed_from"] == "pegasus"


def test_parse_survives_oversized_and_hostile_values():
    hostile = py_heartbeat("x", hostname="A" * 5000 + "\x1b[2J" + "\nFORGED LINE")
    rec = np.parse_heartbeat("agents.x.heartbeat", hostile)
    assert len(rec["hostname"]) <= 120
    assert "\n" not in rec["hostname"]
    assert "\x1b" not in rec["hostname"]


# --------------------------------------------------------------------------
# 2. PeerStore — bounded, arrival-clock keyed
# --------------------------------------------------------------------------


def test_store_rejects_non_heartbeat_subjects():
    store = np.PeerStore()
    # A plausible heartbeat body on another subject is not liveness evidence.
    assert store.record_heartbeat("agents.victim.dm.me.reply", py_heartbeat("victim"), now=1.0) is False
    assert "victim" not in store.snapshot(now=1.0)
    assert store.record_heartbeat("agents.victim.heartbeat", py_heartbeat("victim"), now=1.0) is True
    assert "victim" in store.snapshot(now=1.0)


def test_store_ignores_our_own_echo():
    store = np.PeerStore()
    assert store.record_heartbeat("agents.me.heartbeat", py_heartbeat("me"), now=1.0, self_user="me") is False
    assert "me" not in store.snapshot(now=1.0)


def test_store_tracks_first_seen_and_beat_count():
    store = np.PeerStore()
    store.record_heartbeat("agents.a.heartbeat", py_heartbeat("a"), now=100.0)
    store.record_heartbeat("agents.a.heartbeat", py_heartbeat("a"), now=160.0)
    snap = store.snapshot(now=160.0)
    assert snap["a"]["beats"] == 2
    assert snap["a"]["first_seen"] == pytest.approx(100.0)


def test_store_rejects_bad_limits():
    with pytest.raises(ValueError):
        np.PeerStore(ttl_s=0)
    with pytest.raises(ValueError):
        np.PeerStore(max_entries=0)


def test_store_last_seen_is_arrival_time_not_published_ts():
    store = np.PeerStore()
    # A peer with a far-future ts must still age out on our clock.
    future = json.dumps({"v": 1, "type": "heartbeat", "ts": "2999-01-01T00:00:00+00:00", "from": "skewed"})
    store.record("agents.skewed.heartbeat", future, now=1_000.0)
    snap = store.snapshot(now=1_000.0 + store.ttl_s + 1)
    assert "skewed" not in snap


def test_store_replaces_entry_and_keeps_count_bounded():
    store = np.PeerStore(max_entries=3)
    for i, peer in enumerate(("a", "b", "c")):
        store.record(f"agents.{peer}.heartbeat", py_heartbeat(peer), now=100.0 + i)
    store.record("agents.a.heartbeat", py_heartbeat("a"), now=200.0)
    assert set(store.snapshot(now=200.0)) == {"a", "b", "c"}
    store.record("agents.d.heartbeat", py_heartbeat("d"), now=210.0)
    snap = store.snapshot(now=210.0)
    assert "d" in snap and "b" not in snap  # oldest last-seen evicted
    assert len(snap) <= 3


def test_store_evicts_expired_on_read():
    store = np.PeerStore(ttl_s=60)
    store.record("agents.a.heartbeat", py_heartbeat("a"), now=100.0)
    assert "a" in store.snapshot(now=120.0)
    assert "a" not in store.snapshot(now=100.0 + 61)


# --------------------------------------------------------------------------
# 3. Join view — directory + config, with honest absence
# --------------------------------------------------------------------------


class _Dir:
    def __init__(self, agents):
        self._agents = agents

    def summary(self):
        return self._agents


def _config(peers=None, enabled=True, enforcing=False):
    return {
        "e2e_enabled": enabled,
        "e2e_enforcing": enforcing,
        "peers": peers or {},
    }


def test_view_joins_directory_key_state():
    store = np.PeerStore()
    store.record("agents.zeta.heartbeat", ts_heartbeat("bot-zeta"), now=1_000.0)
    store.record("agents.hermes.heartbeat", py_heartbeat("hermes"), now=1_050.0)
    directory = _Dir(
        {
            "bot-zeta": [{"kid": "k1-2026-11", "not_after": "2027-11-01"}],
            "hermes": [{"kid": "k1-2026-11", "not_after": "2026-10-01"}],
        }
    )
    out = np.build_peers_view(store, directory, _config(), now=1_100.0)
    assert "bot-zeta" in out
    assert "k1-2026-11" in out
    assert "expired" in out
    assert "0.9.4" in out  # TS peer reports a version


def _keydir(e2e_mod, agents: dict):
    """A real KeyDirectory loaded from a stub fetcher (the class takes one)."""
    url = "https://schemas.demo.example.invalid/nats/agent-keys.json"

    async def fetcher(_u: str) -> dict:
        return {"agents": agents}

    directory = e2e_mod.KeyDirectory(url, fetcher=fetcher)
    asyncio.run(directory.refresh())
    return directory


def test_key_directory_summary_is_metadata_only(e2e_mod):
    """`summary()` exists to be rendered. If it ever grew `xkey_pub`, a status
    tool would become a key-transport channel and one refactor from a real leak.

    The bytes here are synthetic but structurally valid (32 bytes, standard
    base64) so the entries survive KeyDirectory's own validation instead of
    being silently skipped and making this test vacuous.
    """
    pub = base64.b64encode(b"\x01" * 32).decode()
    directory = _keydir(
        e2e_mod,
        {
            "lyra": [{"kid": "k1-2026", "xkey_pub": pub, "not_before": "2026-01-01", "not_after": "2027-01-01"}],
            "broken": [{"kid": "k2", "not_before": "2026-01-01"}],
        },
    )
    summary = directory.summary()
    assert summary["lyra"] == [{"kid": "k1-2026", "not_before": "2026-01-01", "not_after": "2027-01-01"}]
    for entry in summary["lyra"]:
        assert set(entry) == {"kid", "not_before", "not_after"}
    assert pub not in repr(summary)
    # Proof the fixture was not silently dropped by validation: the malformed
    # entry is gone, the valid one is not.
    assert "lyra" in directory._agents
    # KeyDirectory keeps the agent's key with an empty list when every entry was
    # dropped. That is the shape the renderer must not misread as "key on file".
    assert directory._agents["broken"] == []


def test_view_does_not_claim_a_key_for_an_agent_whose_entries_were_all_dropped(e2e_mod):
    """The bug this pins: KeyDirectory retains `agent: []` after dropping every
    malformed entry, and a bare membership test on the directory put such an
    agent under 'directory-only (key on file, never heard from)' — a false fact
    an operator would act on by minting, or by trusting a key that is not there."""
    pub = base64.b64encode(b"\x03" * 32).decode()
    directory = _keydir(
        e2e_mod,
        {
            "ghost": [{"kid": "k8", "not_before": "2026-01-01"}],  # malformed: no xkey_pub
            "lyra": [{"kid": "k1", "xkey_pub": pub, "not_before": "2026-01-01", "not_after": "2027-01-01"}],
        },
    )
    assert list(directory.summary()) == ["ghost", "lyra"], "fixture relies on the empty-list shape"
    out = np.build_peers_view(np.PeerStore(), directory, _config(), now=1_000.0)
    assert "ghost" not in out, "an agent with no usable entry was listed as directory-known"
    assert "lyra" in out and "kid=k1" in out
    assert "directory agents: 1" in out


def test_view_accepts_a_key_directory_object(e2e_mod):
    """The view must take the live object (what P1 will hand it), not only a
    pre-dug dict, and still never render key bytes."""
    store = np.PeerStore()
    store.record("agents.lyra.heartbeat", py_heartbeat("lyra"), now=1_000.0)
    pub = base64.b64encode(b"\x02" * 32).decode()
    directory = _keydir(
        e2e_mod,
        {"lyra": [{"kid": "k7", "xkey_pub": pub, "not_before": "2026-01-01", "not_after": "2027-01-01"}]},
    )
    out = np.build_peers_view(store, directory, _config(), now=1_010.0)
    assert "kid=k7" in out
    assert pub not in out and "xkey_pub" not in out


def test_view_marks_peer_seen_without_directory_entry():
    """`no-key` is only legitimate when a directory EXISTS and simply lacks this
    peer. With an empty/absent directory the renderer says `directory-not-wired`
    instead (pinned separately) so pre-P1 state is never misread as a minting gap."""
    store = np.PeerStore()
    store.record("agents.nova.heartbeat", py_heartbeat("nova"), now=1_000.0)
    directory = _Dir({"lyra": [{"kid": "k9", "not_after": "2027-01-01"}]})
    out = np.build_peers_view(store, directory, _config(), now=1_010.0)
    assert "no-key" in out and "nova" in out


def test_view_lists_directory_entry_never_seen_alive():
    """A key on file for a peer we have never heard from is exactly what the
    canary needs to see before it flips a flag."""
    out = np.build_peers_view(
        np.PeerStore(),
        _Dir({"ghost": [{"kid": "k9", "not_after": "2028-01-01"}]}),
        _config(),
        now=1_000.0,
    )
    assert "ghost" in out
    assert "never-seen" in out


def test_view_orders_stale_after_fresh():
    store = np.PeerStore()
    store.record("agents.fresh.heartbeat", py_heartbeat("fresh"), now=1_000.0)
    # 210 s old: past the 300 s? no — inside TTL (600 s), past stale_after (180).
    store.record("agents.old.heartbeat", py_heartbeat("old"), now=800.0)
    out = np.build_peers_view(store, _Dir({}), _config(), now=1_010.0, stale_after_s=180)
    assert out.index("fresh") < out.index("old")
    assert "STALE" in out


def test_view_survives_malformed_directory_dates():
    """KeyDirectory validates on load, but the view must not crash on a date it
    cannot compare — the same leniency the decrypt path uses."""
    out = np.build_peers_view(
        np.PeerStore(),
        _Dir({"weird": [{"kid": "k1", "not_after": "not-a-date"}]}),
        _config(),
        now=1_000.0,
    )
    assert "weird" in out


def test_view_never_emits_key_material():
    seed = "SU" + "AJT4W7KQ2B6YH3MN9VC1XZ8LP0RFDESGUOIKMAJYBNQTB7C4VWX"
    xkey_pub = base64.b64encode(bytes(range(32))).decode()
    store = np.PeerStore()
    store.record(
        "agents.a.heartbeat",
        json.dumps({"v": 1, "type": "heartbeat", "from": "a", "note": seed}),
        now=1_000.0,
    )
    directory = _Dir({"a": [{"kid": "k1", "xkey_pub": xkey_pub, "not_after": "2028-01-01"}]})
    out = np.build_peers_view(store, directory, _config(), now=1_010.0)
    assert seed not in out
    assert xkey_pub not in out


def test_view_is_empty_safe():
    out = np.build_peers_view(np.PeerStore(), None, None, now=1_000.0)
    assert isinstance(out, str) and out


# --------------------------------------------------------------------------
# 4. Adapter glue — server.ts boots at import, so glue is pinned from source
# --------------------------------------------------------------------------


@pytest.fixture(scope="module")
def adapter_src() -> str:
    return _find("adapter.py").read_text()


def test_nats_peers_tool_is_registered(adapter_src: str):
    assert '"nats_peers"' in adapter_src
    tool_block = adapter_src.split("_TOOLS = {", 1)[1]
    assert "nats_peers_tool" in tool_block


def test_peers_tool_description_is_read_only_and_says_no_keys(adapter_src: str):
    block = adapter_src.split('"nats_peers"', 1)[1][:1_200]
    lowered = block.lower()
    assert "read-only" in lowered
    assert "key material" in lowered


def test_disconnect_clears_the_store_behaviourally(adapter_mod):
    """Source-order pins the CALL exists; this pins the CLEAR happens.

    Bound to a bare namespace so the real method runs without booting the
    adapter: a mutant that empties the helper must fail here, which a
    `"_peers" in body` string check cannot see (mutation survivor j).
    """
    from types import MethodType

    store = np.PeerStore()
    store.record("agents.lyra.heartbeat", py_heartbeat("lyra"), now=1_000.0)
    assert len(store) == 1, "fixture wrote nothing"
    host = SimpleNamespace(_peers=store)
    MethodType(adapter_mod.NatsAdapter._reset_peer_store, host)()
    assert len(store) == 0, "peer entries survived a disconnect"


def test_peers_store_is_cleared_on_disconnect(adapter_src: str):
    """Stale entries after a reconnect would report peers we stopped hearing.
    Pinned inside the disconnect path, not merely 'somewhere in the file'."""
    body = adapter_src.split("async def disconnect", 1)[1]
    assert "_peers" in body and ".clear()" in body, "disconnect does not clear the peer store"


# --------------------------------------------------------------------------
# 4b. The tool itself — registration text is not evidence the function runs
# --------------------------------------------------------------------------


@pytest.fixture(scope="module")
def e2e_mod():
    """The real e2e module (same plain import test_e2e.py uses), for the
    KeyDirectory side of the join."""
    pytest.importorskip("e2e")
    import importlib

    base = _find("e2e.py").parent
    if str(base) not in sys.path:
        sys.path.insert(0, str(base))
    return importlib.import_module("e2e")


@pytest.fixture(scope="module")
def adapter_mod():
    """The real adapter module, loaded through the lane's proven loader.

    Reused rather than re-implemented (the `gateway.*` stubs live in
    gateway_stubs).
    REPO goes on sys.path first: loaded flat, adapter.py resolves its siblings
    (e2e_stamp, nats_peers) from there, and the standalone run of this file must
    not depend on another test file having edited sys.path.
    """
    from gateway_stubs import _load_adapter_module

    base = _find("adapter.py").parent
    if str(base) not in sys.path:
        sys.path.insert(0, str(base))
    module, _cfg = _load_adapter_module()
    return module


def test_the_adapter_under_test_imports_this_copy_of_nats_peers(adapter_mod):
    """The mutation-proofing guard: assert module IDENTITY, not file content.

    A survivor in the first D1 run was not a missing test. A pristine
    `nats_peers.py` sat one directory above the copy under test, landed earlier
    on sys.path, and every test imported THAT while the harness mutated a
    different file. Green output proved nothing about which bytes ran.
    """
    expected = _find("nats_peers.py").resolve()
    # __module__ is the dotted NAME the class came from; its module object is the
    # one whose __file__ matters. (Checking `fn.__globals__` would only restate
    # the adapter's own __name__ and pass unconditionally.)
    names = {getattr(adapter_mod, a).__module__ for a in ("_PeerStore", "_build_peers_view")}
    assert len(names) == 1, f"adapter split its nats_peers imports across {names}"
    mod = sys.modules[names.pop()]
    assert Path(mod.__file__).resolve() == expected, (
        f"adapter imported nats_peers from {mod.__file__}, expected {expected}"
    )


def _use_real_e2e_status(adapter_mod, monkeypatch):
    """Install a stand-in for `e2e_status` that computes the flags the same way
    the real one does (enabled AND any peer with require_from/write).

    The peers tool now READS that function instead of recomputing the rule
    (finding F7), so a fake `_e2e` state needs the function to exist. The
    stand-in mirrors e2e_stamp.e2e_status rather than inventing values, and a
    test above pins the flag rule itself.
    """

    def fake_status(state):
        cfg = state.cfg
        enforced = [n for n, pc in sorted(cfg.peers.items()) if pc.require_from or pc.write]
        return {"enabled": bool(cfg.enabled), "enforcing": bool(cfg.enabled) and bool(enforced)}

    monkeypatch.setattr(adapter_mod, "e2e_status", fake_status)


def test_peers_tool_reports_when_no_adapter_is_running(adapter_mod, monkeypatch):
    monkeypatch.setattr(adapter_mod, "_active_adapter", lambda: None)
    assert "not running" in adapter_mod.nats_peers_tool({})


def test_peers_tool_renders_a_live_peer(adapter_mod, monkeypatch):
    _use_real_e2e_status(adapter_mod, monkeypatch)
    """End-to-end through the real function: store -> join -> rendered text.

    One injected clock for both the write and the read: the store's default is
    `time.monotonic()`, so recording at a wall-clock-shaped `now` and then
    reading with the default would put the entry in the future (that is how the
    first cut of this test failed).
    """
    clock = SimpleNamespace(t=1_000.0)
    store = np.PeerStore(now_fn=lambda: clock.t)
    store.record_heartbeat("agents.lyra.heartbeat", ts_heartbeat("lyra"))
    fake = SimpleNamespace(
        _peers=store,
        _e2e=SimpleNamespace(
            cfg=SimpleNamespace(
                enabled=True,
                peers={
                    "lyra": SimpleNamespace(write=True, require_from=False),
                    "cygnus": SimpleNamespace(write=False, require_from=True),
                },
            ),
        ),
    )
    monkeypatch.setattr(adapter_mod, "_active_adapter", lambda: fake)
    out = adapter_mod.nats_peers_tool({})
    assert "lyra" in out
    assert "v0.9.4" in out
    assert "write=true require_from=false" in out
    # A configured peer we have never heard from still shows its flags: the
    # canary needs to see what flipping a flag would do before flipping it.
    assert "cygnus" in out and "require_from=true" in out
    assert "configured-only" in out
    # Absence of directory information is reported as unknown, never as no-key:
    # `no-key` is a directory fact, and asserting one we do not hold would send
    # an operator chasing a minting problem that does not exist.
    assert "key=unknown" in out
    assert "enabled=true" in out and "enforcing=true" in out


def test_peers_tool_says_directory_not_wired_before_p1(adapter_mod, monkeypatch):
    """Pre-P1 honesty: with no KeyDirectory in the adapter the view must not
    imply the peers lack keys. That false fact would send the canary chasing a
    minting gap instead of the missing P1 wiring."""
    _use_real_e2e_status(adapter_mod, monkeypatch)
    clock = SimpleNamespace(t=1_000.0)
    store = np.PeerStore(now_fn=lambda: clock.t)
    store.record_heartbeat("agents.lyra.heartbeat", ts_heartbeat("lyra"))
    fake = SimpleNamespace(_peers=store, _e2e=SimpleNamespace(cfg=SimpleNamespace(enabled=True, peers={})))
    monkeypatch.setattr(adapter_mod, "_active_adapter", lambda: fake)
    out = adapter_mod.nats_peers_tool({})
    line = next(ln for ln in out.splitlines() if ln.strip().startswith("lyra"))
    assert "key=directory-not-wired" in line
    assert "key=no-key" not in line
    assert "kid=" not in out


def test_peers_tool_never_renders_key_material(adapter_mod, monkeypatch):
    """Key state comes from the directory when P1 wires one in; until then the
    renderer says `directory-not-wired`. Either way it must never echo a key."""
    _use_real_e2e_status(adapter_mod, monkeypatch)
    directory = {
        "lyra": [{"kid": "k1", "not_before": "2026-01-01", "not_after": "2027-01-01", "xkey_pub": "PUBKEYBYTES"}],
        "ghost": [{"kid": "k2", "not_before": "2026-01-01", "not_after": "2026-02-01", "xkey_pub": "OTHER"}],
    }
    clock = SimpleNamespace(t=1_000.0)
    store = np.PeerStore(now_fn=lambda: clock.t)
    store.record_heartbeat("agents.lyra.heartbeat", ts_heartbeat("lyra"))
    fake = SimpleNamespace(
        _peers=store,
        _e2e=SimpleNamespace(cfg=SimpleNamespace(enabled=True, peers={}), keys={"directory": directory}),
    )
    monkeypatch.setattr(adapter_mod, "_active_adapter", lambda: fake)
    out = adapter_mod.nats_peers_tool({})
    assert "kid=k1" in out and "key=valid" in out
    # A directory entry for a peer we never heard from is its own section.
    assert "ghost" in out and "never heard from" in out
    for banned in ("PUBKEYBYTES", "OTHER", "xkey_pub"):
        assert banned not in out, f"tool leaked {banned!r} into a model-visible view"


# --------------------------------------------------------------------------
# 5. CI wiring — an unlisted test file is a test that never runs
# --------------------------------------------------------------------------


def test_ci_runs_the_peers_tests_and_modules():
    if ".gitlab-ci.yml" not in {
        f.name for d in (Path(__file__).parent, Path(__file__).parent.parent) for f in d.iterdir()
    }:
        pytest.skip("no CI file in this copy")
    ci = _find(".gitlab-ci.yml").read_text()
    assert "test_nats_peers.py" in ci
    assert "cp nats_peers.py" in ci
    assert "nats_peers.py" in ci.split("ruff format --check")[1].split("\n")[0]
    assert "nats_peers.py" in ci.split("ruff check ")[1].split("\n")[0]


def test_module_imports_without_the_hermes_runtime():
    """Already imported by every test above via importlib; assert the module has
    no gateway.* dependency so CI's isolated /tmp/verify copy keeps working."""
    src = _find("nats_peers.py").read_text()
    assert "gateway." not in src


def test_monotonic_default_is_injectable():
    store = np.PeerStore(now_fn=lambda: 42.0)
    store.record("agents.a.heartbeat", py_heartbeat("a"))
    assert store.snapshot(now=42.0)["a"]["last_seen"] == pytest.approx(42.0)
    assert time.monotonic() > 0


HEARTBEAT_ROUTE = "agents.*.heartbeat"


class FakeSub:
    def __init__(self, subject, cb):
        self.subject = subject
        self.cb = cb

    async def unsubscribe(self):
        pass


class FakeSubscribeClient:
    """Records every subscribe() so the wiring can be asserted, and lets a test
    fire the callback the way nats-py would."""

    def __init__(self):
        self.subscriptions = []

    async def subscribe(self, subject, cb=None, **_kw):
        # Enforce the REAL library's callback contract: nats-py's
        # Subscription._start refuses a non-coroutine cb. The old fake accepted
        # anything, which is how a sync heartbeat cb shipped green and then
        # failed live with "must use coroutine for subscriptions".
        assert_nats_cb(cb)
        self.subscriptions.append(FakeSub(subject, cb))
        return self.subscriptions[-1]


def fire(cb, msg):
    """Deliver one frame the way nats-py does: await the coroutine callback."""
    asyncio.run(cb(msg))


def _function_body(src: str, name: str) -> str:
    """Source of a method/function by name: from its `def` line to the next
    same-indentation `def`/`class`. A regex over the file, not an import, so the
    assertion is about the shipped text even when the module cannot be imported
    in isolation."""
    m = re.search(rf"^(\s*)(?:async )?def {re.escape(name)}\(", src, re.M)
    assert m, f"{name} not found"
    indent = m.group(1)
    rest = src[m.start() :]
    nxt = re.search(rf"\n{indent}(?:async )?def |\n{indent}class ", rest[len(m.group(0)) :])
    return rest if nxt is None else rest[: len(m.group(0)) + nxt.start()]


def _beat_adapter(adapter_mod, *, with_peers=True):
    """A stand-in host with the pieces the heartbeat wiring needs, carrying the
    REAL bound methods (MethodType, as the disconnect test does) so the tests
    exercise adapter code rather than a re-implementation of it."""
    host = SimpleNamespace(_peers=adapter_mod._PeerStore() if with_peers else None, _user="me")
    host._heartbeat_cb = MethodType(adapter_mod.NatsAdapter._heartbeat_cb, host)
    host._subscribe_heartbeats = MethodType(adapter_mod.NatsAdapter._subscribe_heartbeats, host)
    return host


def test_B1_the_adapter_subscribes_to_agent_heartbeats(adapter_mod):
    """The store had no producer: no subscription existed, so `nats_peers` could
    only ever print zero live peers however many heartbeats the fleet published.
    """
    nc = FakeSubscribeClient()
    host = _beat_adapter(adapter_mod)
    asyncio.run(host._subscribe_heartbeats(nc))
    assert [s.subject for s in nc.subscriptions] == [HEARTBEAT_ROUTE]
    assert nc.subscriptions[0].cb is not None


def test_B1_the_heartbeat_callback_feeds_the_store_and_nothing_else(adapter_mod, monkeypatch):
    """Integration, not injection: fire the callback the subscription received
    and assert (a) the peer becomes visible and (b) no delivery path runs.
    The old capture sat inside `_on_message`, which is exactly the path a
    heartbeat must never join.
    """
    host = _beat_adapter(adapter_mod)

    def boom(*_a, **_kw):  # pragma: no cover - only reached if delivery is touched
        raise AssertionError("a heartbeat frame entered a delivery path")

    monkeypatch.setattr(adapter_mod.NatsAdapter, "_on_message", boom)
    monkeypatch.setattr(adapter_mod.NatsAdapter, "_on_route_message", boom)
    monkeypatch.setattr(adapter_mod.NatsAdapter, "_handle_inbound", boom, raising=False)

    nc = FakeSubscribeClient()
    asyncio.run(host._subscribe_heartbeats(nc))
    cb = nc.subscriptions[0].cb
    # nats-py only accepts a coroutine cb; the body never awaits, so liveness
    # work still cannot queue behind traffic.
    msg = SimpleNamespace(subject="agents.lyra.heartbeat", data=ts_heartbeat("lyra").encode(), reply="")
    fire(cb, msg)

    snap = host._peers.snapshot(now=time.monotonic())
    assert "lyra" in snap, snap
    # a pong/reply target on the frame must not turn the rail into a responder
    assert not hasattr(host, "_pong_sent")


def test_B1_the_callback_survives_a_missing_store_and_junk_frames(adapter_mod):
    """A liveness rail must not be able to kill a subscription: no store, a
    non-JSON body and a foreign subject are all silently ignored."""
    host = _beat_adapter(adapter_mod, with_peers=False)
    nc = FakeSubscribeClient()
    asyncio.run(host._subscribe_heartbeats(nc))
    cb = nc.subscriptions[0].cb
    for subject, body in (
        ("agents.lyra.heartbeat", b"not json"),
        ("agents.lyra.dm.me.reply", py_heartbeat("lyra").encode()),
        ("agents..heartbeat", b"{}"),
        ("agents.lyra.heartbeat", None),
        (None, b"{}"),
    ):
        fire(cb, SimpleNamespace(subject=subject, data=body, reply=""))

    host2 = _beat_adapter(adapter_mod)
    cb2 = FakeSubscribeClient()
    asyncio.run(host2._subscribe_heartbeats(cb2))
    fire(
        cb2.subscriptions[0].cb,
        SimpleNamespace(subject="agents.lyra.dm.me.reply", data=py_heartbeat("lyra").encode(), reply=""),
    )
    assert len(host2._peers) == 0


def test_B1_the_connection_subscribes_the_heartbeat_rail():
    """Glue pin. `_connect_pools` needs a live nats-py client, so the wiring can
    only be asserted at the source level — the same discipline the TS lane uses
    for `server.ts`. Location matters: subscriptions belong to the CONNECTION
    (a failover builds a new client and re-runs `_connect_pools`), and the rail
    must be appended to `self._subscriptions` so disconnect tears it down."""
    src = _find("adapter.py").read_text()
    pools = src[src.index("async def _connect_pools(") : src.index("async def _on_nc_closed")]
    assert "await self._subscribe_heartbeats(nc)" in pools
    assert pools.index("for route in self._routes:") < pools.index("await self._subscribe_heartbeats(nc)")
    assert "self._subscriptions.append(await self._subscribe_heartbeats(nc))" in pools
    # and connect() must still reach this path
    connect = src[src.index("async def connect(") : src.index("async def _connect_pools(")]
    assert "_connect_pools()" in connect


def test_B2_the_peer_token_rule_is_the_adapters_own(adapter_mod):
    """`nats_peers` validates a subject-derived name with the adapter's peer-token
    regex. Two copies of that rule drifting is how an escape sequence reached the
    tool output, so the two modules must agree token for token."""
    # NOT `np._PEER_TOKEN_RE.pattern == adapter._PEER_TOKEN_RE.pattern`: when the
    # import succeeds the two names are the SAME object, so that assertion is
    # self-equality and proves nothing. Compare the FALLBACK LITERAL in the source
    # against the adapter's live pattern — that is the copy that can drift.
    src = _find("nats_peers.py").read_text()
    branch = src[src.index("except Exception:  # pragma: no cover - standalone") :]
    lit = re.search('_PEER_TOKEN_RE = re\\.compile\\(r"([^"]+)"\\)', branch)
    assert lit, "no standalone _PEER_TOKEN_RE fallback literal found (test proves nothing)"
    assert lit.group(1) == adapter_mod._PEER_TOKEN_RE.pattern, "the standalone fallback drifted"
    assert np._PEER_TOKEN_RE.pattern == adapter_mod._PEER_TOKEN_RE.pattern
    for token, ok in (
        ("lyra", True),
        ("bot-zeta", True),
        ("cygnus_2", True),
        ("x\x1b[31m<evil>", False),
        ("two words", False),
        ("a.b", False),
        ("-lead", False),
        ("", False),
        ("x" * 65, False),
    ):
        assert (adapter_mod._PEER_TOKEN_RE.fullmatch(token) is not None) is ok, token
        assert np._HEARTBEAT_SUBJECT_RE.match(f"agents.{token}.heartbeat") is not None or not ok, token


def test_B2_a_forged_subject_token_is_rejected(adapter_mod):
    """`agents.<ESC>[31m<evil>.heartbeat` was accepted as a peer named with an
    escape sequence, and the text reached the tool output."""
    evil = "agents.x\x1b[31m<evil>.heartbeat"
    store = np.PeerStore(now_fn=lambda: 10.0)
    assert store.record_heartbeat(evil, py_heartbeat("x"), now=10.0) is False
    assert len(store) == 0
    out = np.build_peers_view(store, None, {"peers": {}}, now=10.0, now_date="2026-11-06")
    assert "\x1b" not in out
    # the adapter's own validator is the single rule for a peer token
    assert adapter_mod._PEER_TOKEN_RE.fullmatch("x\x1b[31m<evil>") is None


def test_B2_valid_tokens_still_work_dots_and_spaces_do_not():
    store = np.PeerStore(now_fn=lambda: 10.0)
    assert store.record_heartbeat("agents.bot-zeta.heartbeat", py_heartbeat("c"), now=10.0) is True
    assert store.record_heartbeat("agents.two words.heartbeat", py_heartbeat("t"), now=10.0) is False
    assert store.record_heartbeat("agents.-lead.heartbeat", py_heartbeat("l"), now=10.0) is False
    assert store.record_heartbeat("agents.lyra.extra.heartbeat", py_heartbeat("i"), now=10.0) is False
    assert store.record_heartbeat("agents.lyra.heartbeat.", py_heartbeat("i"), now=10.0) is False
    assert len(store) == 1


def test_B3_the_subscription_list_is_stored_as_a_count():
    """Bytes, not entries: a TS heartbeat carries its full subscription list, and
    storing it per peer is an unbounded value in a bounded map."""
    store = np.PeerStore(now_fn=lambda: 10.0)
    payload = json.loads(ts_heartbeat("lyra"))
    payload["subscriptions"] = [f"agents.lyra.dm.{i}.>" for i in range(5000)]
    assert store.record_heartbeat("agents.lyra.heartbeat", json.dumps(payload), now=10.0) is True
    rec = store.snapshot(now=10.0)["lyra"]
    assert rec["subscriptions_count"] == 5000
    assert "subscriptions" not in rec or not isinstance(rec["subscriptions"], list)


def test_B4_service_ticks_cannot_evict_real_peers():
    """The old path took a service peer's name from the BODY, so one publisher on
    any subject ending in `.heartbeat` could mint names until `max_entries`
    pushed every real agent out."""
    store = np.PeerStore(now_fn=lambda: 10.0, max_entries=3)
    store.record_heartbeat("agents.lyra.heartbeat", ts_heartbeat("lyra"), now=10.0)
    store.record_heartbeat("agents.cygnus.heartbeat", py_heartbeat("cygnus"), now=11.0)
    for i in range(50):
        body = json.dumps({"v": 1, "type": "heartbeat", "service": f"fake-{i}"})
        store.record_heartbeat("bridge.heartbeat", body, now=12.0)
        store.record_heartbeat("agents.x.heartbeat", body, now=12.0 + i / 1000)
    names = set(store.snapshot(now=12.0))
    assert {"lyra", "cygnus"} <= names, names
    assert not any(n.startswith("fake-") for n in names), names


def test_B4_the_renderer_no_longer_claims_a_service_kind():
    """`kind=service` was a category the view can no longer hold. Leaving the word
    in the module would promise a row the code cannot produce."""
    src = _find("nats_peers.py").read_text()
    assert "kind=service" not in src
    assert '"kind"' not in src


def test_F5_a_malformed_directory_date_cannot_reach_the_render():
    """`not_after` is directory data, not ours: an unexpected shape must degrade to
    `key=unknown`, not paste itself into the line."""
    directory = {"lyra": [{"kid": "k1", "not_after": "2026-99-99\x1b[31mEVIL", "xkey_pub": "AAEC"}]}
    out = np.build_peers_view(None, directory, {"peers": {}}, now=1.0, now_date="2026-11-06")
    assert "\x1b" not in out
    assert "EVIL" not in out
    assert "key=unknown" in out


def test_F6_docs_match_the_tokens_the_code_can_emit():
    """The tool description promised `key=no-key` while the pre-P1 code prints
    `directory-not-wired`, the docstring advertised a `=?` placeholder nothing
    produces, and the module said "two invariants" above three numbered ones."""
    module_src = _find("nats_peers.py").read_text()
    assert "Three invariants the tests pin" in module_src
    assert "Two invariants" not in module_src
    # exactly three numbered invariants, and the third states the subject scope
    body = module_src[: module_src.index('"""', module_src.index("Three invariants"))]
    assert body.count("\n3. **") == 1 and "\n4. " not in body
    assert "`=?" not in module_src
    adapter_src = _find("adapter.py").read_text()
    tool = adapter_src[adapter_src.index("def nats_peers_tool") : adapter_src.index("def _s(")]
    assert "directory-not-wired" in tool
    # `no-key` may only be described as the state a WIRED directory produces.
    for line in tool.splitlines():
        if "no-key" in line:
            assert "wired" in line.lower() or "arrives" in line.lower() or "P1" in line, line


def test_F7_the_enforcing_flag_comes_from_e2e_status(adapter_mod, monkeypatch):
    """Two ways to compute `enforcing` is two ways for `nats_peers` and
    `nats_e2e_status` to disagree while an operator decides whether to flip a flag."""
    calls = []

    def fake_status(state):
        calls.append(state)
        return {"enabled": True, "enforcing": True, "peers": {"lyra": {"write": False, "require_from": True}}}

    monkeypatch.setattr(adapter_mod, "e2e_status", fake_status)
    store = adapter_mod._PeerStore()
    store.record_heartbeat("agents.lyra.heartbeat", ts_heartbeat("lyra"))
    cfg = SimpleNamespace(enabled=False, peers={}, enabled_trap=None)
    state = SimpleNamespace(cfg=cfg, keys=None)
    monkeypatch.setattr(adapter_mod, "_active_adapter", lambda: SimpleNamespace(_peers=store, _e2e=state, _user="me"))
    out = adapter_mod.nats_peers_tool({})
    assert calls, "nats_peers must read e2e_status(state), not recompute the flag"
    assert "enforcing=true" in out

    adapter_src = _find("adapter.py").read_text()
    tool = adapter_src[adapter_src.index("def nats_peers_tool") : adapter_src.index("def _s(")]
    assert "enabled and any(" not in tool


def _assert_no_control_chars(text: str, *, where: str) -> None:
    """The view is model-visible, so no C0/C1 control character may ride in it:
    an ESC sequence is a terminal escape, not data. Newline is the renderer's own
    line structure (the tool is multi-line by design) and is exempted; CR is not.
    """
    for ch in text:
        o = ord(ch)
        if ch == "\n":
            continue
        assert not (o < 0x20 or 0x7F <= o <= 0x9F), f"{where}: control char U+{o:04X} in tool output"


def test_B1_a_published_heartbeat_is_visible_in_the_tool_text(adapter_mod, monkeypatch):
    """The earlier integration test stopped at `PeerStore`, which still let a
    correct store sit behind a tool reading a different object. This walks the
    whole internal path — subscribe -> callback -> store -> rendered tool text —
    with only `_active_adapter` faked.
    """
    _use_real_e2e_status(adapter_mod, monkeypatch)
    host = _beat_adapter(adapter_mod)
    monkeypatch.setattr(adapter_mod, "_active_adapter", lambda: host)

    nc = FakeSubscribeClient()
    asyncio.run(host._subscribe_heartbeats(nc))
    fire(
        nc.subscriptions[0].cb,
        SimpleNamespace(subject="agents.lyra.heartbeat", data=ts_heartbeat("lyra").encode(), reply=""),
    )

    out = adapter_mod.nats_peers_tool({})
    line = next((ln for ln in out.splitlines() if ln.strip().startswith("lyra")), "")
    assert "lyra" in line, out
    assert "v0.9.4" in line, line  # body metadata reached the render
    assert "alive" in out.lower(), out


def test_B2_a_control_character_in_the_subject_token_never_reaches_output(adapter_mod, monkeypatch):
    """"""
    host = _beat_adapter(adapter_mod)
    monkeypatch.setattr(adapter_mod, "_active_adapter", lambda: host)
    nc = FakeSubscribeClient()
    asyncio.run(host._subscribe_heartbeats(nc))
    cb = nc.subscriptions[0].cb

    evil = "x\x1b[31m<evil>"
    fire(cb, SimpleNamespace(subject=f"agents.{evil}.heartbeat", data=ts_heartbeat("victim").encode(), reply=""))
    assert len(host._peers) == 0, "an invalid subject token created a row"
    out = adapter_mod.nats_peers_tool({})
    _assert_no_control_chars(out, where="subject-token frame")
    assert "<evil>" not in out
    assert "evil" not in out.replace("nats_peers", ""), f"token leaked: {out!r}"


def test_B2_body_injection_is_cleaned_before_the_render_too(adapter_mod, monkeypatch):
    """The second injection route: a VALID subject with a hostile `from`. The
    claim is telemetry, so it must arrive sanitised — the render is allowed to
    trust what `parse_heartbeat` stored, and that trust is what this pins."""
    host = _beat_adapter(adapter_mod)
    monkeypatch.setattr(adapter_mod, "_active_adapter", lambda: host)
    nc = FakeSubscribeClient()
    asyncio.run(host._subscribe_heartbeats(nc))
    fire(
        nc.subscriptions[0].cb,
        SimpleNamespace(
            subject="agents.lyra.heartbeat",
            data=json.dumps(
                {"from": "prom\x1b[2J<scam>\nfeels:man", "ts": "2026-11-06T05:00:00Z", "version": "1\x07.0"}
            ).encode(),
            reply="",
        ),
    )
    out = adapter_mod.nats_peers_tool({})
    _assert_no_control_chars(out, where="body claim")
    # the claim survived as text (so the operator still sees the divergence)…
    claim_line = next(ln for ln in out.splitlines() if "CLAIMED-from=" in ln)
    claim = claim_line.split("CLAIMED-from=", 1)[1]
    assert claim.startswith("prom"), claim
    # …whitelist-cleaned: no markup, and the embedded newline did not forge a row
    assert re.fullmatch(r"[A-Za-z0-9 .:+/@_-]*", claim), repr(claim)
    assert not any(ln.strip().startswith("feels") for ln in out.splitlines()), out
    # and the real peer is still the subject's, not the body's
    assert claim_line.strip().startswith("lyra"), claim_line
    assert "victim" not in out


def test_B4_no_delivery_path_records_liveness(adapter_mod):
    """B4, the part the store-level tests could not see."""
    src = _find("adapter.py").read_text()
    body = _function_body(src, "_on_message")
    assert "record_heartbeat" not in body, "_on_message still records liveness"
    assert "PeerStore" not in body, "_on_message still touches the peer store"
    # …and the claim is not vacuous: the rail really does write.
    assert "record_heartbeat" in _function_body(src, "_heartbeat_cb")


def test_B3_one_junk_frame_cannot_grow_a_record_without_bound():
    """B3 in bytes, not entries."""
    junk = json.dumps(
        {
            "from": "lyra",
            "ts": "2" + ("0" * 200_000),
            "version": "v" * 200_000,
            "hostname": "h" * 500_000,
            "auth": "a" * 100_000,
            "subscriptions": ["s"] * 100_000,
        }
    )
    rec = np.parse_heartbeat("agents.lyra.heartbeat", junk.encode())
    assert rec is not None, "the junk frame was not parseable at all (test proves nothing)"
    assert rec["subscriptions_count"] == 100_000, "a list must still be a count"
    assert len(repr(rec)) < 2_000, f"record grew to {len(repr(rec))} bytes from one frame"
    # and the renderer cannot be made to spill either
    store = np.PeerStore()
    store.record_heartbeat("agents.lyra.heartbeat", junk.encode())
    rendered = np.build_peers_view(store, now=1_000.0)
    assert len(rendered) < 4_000, f"tool output grew to {len(rendered)} bytes"
    assert "100000" in rendered  # the count is still reported honestly


def test_F6_the_tool_description_describes_the_code(adapter_mod):
    """"""
    desc = adapter_mod._TOOLS["nats_peers"][1]
    assert "=?" not in desc
    assert "directory-not-wired" in desc
    assert "agents.*.heartbeat" in desc
    # every key token the description names must be a token the renderer emits
    module_src = _find("nats_peers.py").read_text()
    for token in re.findall(r"key=([a-z\-]+)", desc):
        assert f'"{token}"' in module_src or f"'{token}'" in module_src or f"={token}" in module_src, token


def test_25_a_jetstream_republished_heartbeat_never_reaches_the_store(adapter_mod):
    """a stream `republish` onto agents.<x>.heartbeat
    bypasses publish ACLs; such a frame (stored-message headers, a $JS reply) is
    dropped before it can show a forged peer."""
    host = _beat_adapter(adapter_mod)
    host._object_stats = {"js_reflection_dropped": 0}
    data = ts_heartbeat("lyra").encode()
    for extra in (
        {"headers": {"Nats-Stream": "elevation_events", "Nats-Sequence": "7", "Nats-Subject": "mcp.elevation.x"}},
        {"headers": {"nats-stream": "x"}},
        {"reply": "$JS.ACK.elevation_events.c.1.1.1.1.0"},
    ):
        msg = SimpleNamespace(
            subject="agents.lyra.heartbeat", data=data, reply=extra.get("reply", ""), headers=extra.get("headers")
        )
        fire(host._heartbeat_cb, msg)
    assert "lyra" not in host._peers.snapshot(now=time.monotonic())
    assert host._object_stats["js_reflection_dropped"] == 3
    # a plain heartbeat (no JetStream headers) still counts
    fire(host._heartbeat_cb, SimpleNamespace(subject="agents.lyra.heartbeat", data=data, reply="", headers=None))
    assert "lyra" in host._peers.snapshot(now=time.monotonic())
