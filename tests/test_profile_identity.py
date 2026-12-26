"""A multiplexing Hermes gateway builds one adapter per served profile, inside that
profile's runtime scope (gateway/run_adapters.py ``_start_one_profile_adapters``),
and loads the plugin once per profile home under its own module name
(hermes_cli/plugins_loader.py ``_directory_module_name``). A secondary profile's
secrets live in the secret scope; ``os.environ`` still holds the LAUNCH (default)
profile's values. Before the adapter read its identity from ``os.environ``,
so every secondary profile connected as the default agent.
"""

import asyncio
import contextvars
import json
import os
import sqlite3
import sys
import types
from contextlib import contextmanager
from pathlib import Path

import pytest
from gateway_stubs import _load_adapter_module
from test_adapter_behavior import FakeMsg, RecordingNatsClient

DEFAULT_USER = "lyra"
FLASH_USER = "lyra-flash"
FLASH_ROLE_ID = "11111111-2222-3333-4444-555555555555"
FLASH_SECRET_ID = "66666666-7777-8888-9999-000000000000"


class _UnscopedSecretError(RuntimeError):
    pass


class FakeCore:
    """The core surface the plugin reads, with core's semantics (see module doc)."""

    def __init__(self, monkeypatch, root: Path, *, multiplexed: bool = True, routing_home: Path = None):
        self.root = root
        # The launch home (get_routing_process_hermes_home): distinct from the default
        # root when a named profile launched the gateway, so both guards are exercised.
        self.routing_home = routing_home or root
        self.multiplexed = multiplexed
        self._scope = contextvars.ContextVar("fake_secret_scope", default=None)
        self._home = contextvars.ContextVar("fake_home_override", default=None)
        monkeypatch.setenv("HERMES_HOME", str(root))

        scope = types.ModuleType("agent.secret_scope")
        scope.UnscopedSecretError = _UnscopedSecretError
        scope.is_multiplex_active = lambda: self.multiplexed
        scope.current_secret_scope = lambda: (self._scope.get() or (None, None))[0]
        scope.current_secret_scope_home = lambda: (self._scope.get() or (None, None))[1]
        scope.get_secret = self._get_secret
        agent = types.ModuleType("agent")
        agent.secret_scope = scope
        monkeypatch.setitem(sys.modules, "agent", agent)
        monkeypatch.setitem(sys.modules, "agent.secret_scope", scope)

        shared = types.ModuleType("gateway.platforms._shared")
        shared.get_scoped_secret = self._get_scoped_secret
        monkeypatch.setitem(sys.modules, "gateway.platforms._shared", shared)

        consts = types.ModuleType("hermes_constants")
        consts.get_hermes_home = lambda: Path(self._home.get() or os.environ["HERMES_HOME"])
        consts.get_default_hermes_root = lambda: self.root
        consts.get_routing_process_hermes_home = lambda: self.routing_home
        monkeypatch.setitem(sys.modules, "hermes_constants", consts)

    def _routed(self) -> bool:  # secret_scope.serves_routed_profile
        bound = self._scope.get()
        return self.multiplexed or bool(bound and bound[1] and Path(bound[1]) != self.routing_home)

    def _get_secret(self, name, default=None):
        bound = self._scope.get()
        if bound is not None:
            value = bound[0].get(name)
            if value is not None:
                return value
            return default if self._routed() else os.environ.get(name, default)
        if self.multiplexed:
            raise _UnscopedSecretError(name)
        return os.environ.get(name, default)

    def _get_scoped_secret(self, name, default=None):
        try:
            value = self._get_secret(name, None)
        except _UnscopedSecretError:
            value = os.getenv(name)
        return value if value is not None else default

    @contextmanager
    def profile(self, home: Path, secrets: dict):
        """gateway/run.py ``_profile_runtime_scope``: home override + stamped scope."""
        home_token = self._home.set(str(home))
        scope_token = self._scope.set((dict(secrets), str(home)))
        try:
            yield
        finally:
            self._scope.reset(scope_token)
            self._home.reset(home_token)


@pytest.fixture
def core(tmp_path, monkeypatch):
    for name in (
        "NATS_URL",
        "NATS_URLS",
        "NATS_USER",
        "NATS_PASS",
        "NATS_HOST_LABEL",
        "NATS_AUTHENTIK_PASSWORD_SOURCE",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("TELEGRAM_HOME_CHANNEL", raising=False)
    # The default (launch) profile's identity, as the gateway process env holds it.
    monkeypatch.setenv("NATS_USER", DEFAULT_USER)
    monkeypatch.setenv("NATS_PASS", "default-profile-pass")
    root = tmp_path / "hermes"
    (root / "profiles" / "flash").mkdir(parents=True)
    (root / "profiles" / "launcher").mkdir(parents=True)
    return FakeCore(monkeypatch, root, routing_home=root / "profiles" / "launcher")


def _flash_home(core) -> Path:
    return core.root / "profiles" / "flash"


def _module():
    mod, PlatformConfig = _load_adapter_module()
    mod.NATS_AVAILABLE = True
    mod.NATS = RecordingNatsClient
    return mod, PlatformConfig


def _stop(adapter):
    for task in (adapter._heartbeat_task, adapter._digest_task, adapter._jwt_rotate_task):
        if task is not None:
            task.cancel()


STATIC = {"url": "nats://example.invalid:4222", "default_routes": False}


def test_18_two_profiles_get_their_own_user_subscriptions_state_and_claim(core):
    """Default adapter built unscoped, flash adapter built and connected inside its
    scope (as core does): each connects as ITS user, subscribes to ITS inbox, keeps
    ITS state under its own home, and exposes a distinct ``_bot_id`` for core's
    duplicate-credential guard (_adapter_credential_fingerprint)."""
    mod_a, Cfg_a = _module()
    mod_b, Cfg_b = _module()
    flash = _flash_home(core)
    secrets = {"NATS_USER": FLASH_USER, "NATS_PASS": "flash-pass"}

    async def main():
        a = mod_a.NatsAdapter(Cfg_a(extra=dict(STATIC)))
        assert await a.connect() is True
        with core.profile(flash, secrets):
            b = mod_b.NatsAdapter(Cfg_b(extra=dict(STATIC)))
            assert await b.connect() is True
        _stop(a)
        _stop(b)
        return a, b

    a, b = asyncio.run(main())
    assert (a._user, b._user) == (DEFAULT_USER, FLASH_USER)
    kw_a, kw_b = a._nc.connect_kwargs[-1], b._nc.connect_kwargs[-1]
    assert (kw_a["user"], kw_a["password"]) == (DEFAULT_USER, "default-profile-pass")
    assert (kw_b["user"], kw_b["password"]) == (FLASH_USER, "flash-pass")
    subs_a = [s for s, _cb in a._nc.subscriptions]
    subs_b = [s for s, _cb in b._nc.subscriptions]
    assert f"agents.*.dm.{DEFAULT_USER}.>" in subs_a and f"agents.*.dm.{FLASH_USER}.>" not in subs_a
    assert f"agents.*.dm.{FLASH_USER}.>" in subs_b and f"agents.*.dm.{DEFAULT_USER}.>" not in subs_b
    assert Path(a._file_state_dir) == core.root / "nats"
    assert Path(b._file_state_dir) == flash / "nats"
    assert b._conversations.root == flash / "nats" / "conversations"
    assert b._digest.path == flash / "nats" / "digest.jsonl"
    assert (a._bot_id, b._bot_id) == (DEFAULT_USER, FLASH_USER)


def test_18_secondary_without_its_own_user_refuses_instead_of_inheriting(core):
    """No scoped NATS_USER and no configured user: the secondary refuses to connect
    (bad_config, before any client exists) rather than becoming the default agent,
    claims no identity, and env enablement seeds nothing from the default's env."""
    mod, Cfg = _module()
    flash = _flash_home(core)

    async def main():
        with core.profile(flash, {"NATS_PASS": "flash-pass"}):
            seed = mod._env_enablement()
            adapter = mod.NatsAdapter(Cfg(extra=dict(STATIC)))
            ok = await adapter.connect()
        return seed, adapter, ok

    seed, adapter, ok = asyncio.run(main())
    assert seed is None, f"the default profile's env was seeded into the secondary: {seed}"
    assert ok is False
    kind, msg, retryable = adapter.fatal_errors[-1]
    assert kind == "bad_config" and retryable is False and "NATS identity" in msg, (kind, msg)
    assert adapter._nc is None and adapter._user != DEFAULT_USER
    assert adapter._bot_id is None


def test_18_secondary_never_borrows_the_default_password_or_claude_env_file(core, monkeypatch, tmp_path):
    """A secondary with its own user but no scoped NATS_PASS refuses: neither the
    default profile's NATS_PASS nor ~/.claude/channels/nats/.env may stand in."""
    home = tmp_path / "user-home"
    (home / ".claude" / "channels" / "nats").mkdir(parents=True)
    (home / ".claude" / "channels" / "nats" / ".env").write_text("NATS_PASS=launch-host-pass\n")
    monkeypatch.setenv("HOME", str(home))
    mod, Cfg = _module()
    site = types.SimpleNamespace(PASSWORD_ENV_FILE="~/.claude/channels/nats/.env")
    monkeypatch.setattr(mod, "_site", site)
    flash = _flash_home(core)
    for env_pass in ("default-profile-pass", None):
        if env_pass is None:
            monkeypatch.delenv("NATS_PASS", raising=False)  # only the claude env file is left

        async def main():
            with core.profile(flash, {"NATS_USER": FLASH_USER}):
                adapter = mod.NatsAdapter(Cfg(extra=dict(STATIC)))
                return adapter, await adapter.connect()

        adapter, ok = asyncio.run(main())
        assert ok is False and adapter._nc is None, env_pass
        kind, msg, _ = adapter.fatal_errors[-1]
        assert kind == "bad_config" and "NATS_PASS" in msg, (kind, msg)
    # The default profile keeps that fallback exactly as before.
    adapter = mod.NatsAdapter(Cfg(extra=dict(STATIC)))
    assert asyncio.run(adapter.connect()) is True
    _stop(adapter)
    assert adapter._nc.connect_kwargs[-1]["password"] == "launch-host-pass"


def test_18_tools_in_a_profile_publish_through_that_profiles_adapter(core):
    """nats_send in each profile's module instance publishes on that profile's
    connection, under that profile's own subject prefix."""
    mod_a, Cfg_a = _module()
    mod_b, Cfg_b = _module()
    flash = _flash_home(core)
    secrets = {"NATS_USER": FLASH_USER, "NATS_PASS": "flash-pass"}

    async def main():
        loop = asyncio.get_running_loop()
        a = mod_a.NatsAdapter(Cfg_a(extra=dict(STATIC)))
        assert await a.connect() is True
        with core.profile(flash, secrets):
            b = mod_b.NatsAdapter(Cfg_b(extra=dict(STATIC)))
            assert await b.connect() is True
            # Core runs a profile's turn (and its tools) under that profile's scope:
            # gateway/run.py _run_in_executor_with_context copies the contextvars.
            turn_b = contextvars.copy_context()
        args = {"peer": "bot-zeta", "text": "hi", "wait_receipt": False}
        out_b = await loop.run_in_executor(None, turn_b.run, mod_b.nats_send_tool, dict(args))
        out_a = await loop.run_in_executor(None, mod_a.nats_send_tool, dict(args))
        _stop(a)
        _stop(b)
        return a, b, out_a, out_b

    a, b, out_a, out_b = asyncio.run(main())
    assert "Sent DM" in out_a and "Sent DM" in out_b, (out_a, out_b)
    dms_a = [s for s, _p in a._nc.published if ".dm." in s]
    dms_b = [s for s, _p in b._nc.published if ".dm." in s]
    assert dms_b == [f"agents.{FLASH_USER}.dm.bot-zeta.reply"]
    assert dms_a == [f"agents.{DEFAULT_USER}.dm.bot-zeta.reply"]
    assert [p["from"] for s, p in b._nc.published if ".dm." in s] == [FLASH_USER]


class _InjectCtx:
    def __init__(self, profile):
        self.profile_name = profile
        self.injected = []

    def inject_message(self, content, role="user", *, session_key=None, origin=None):
        self.injected.append(session_key)
        return True

    def _gateway_injection_allowed(self):
        return True


def _session_index(home: Path, key: str, sid: str):
    (home / "sessions").mkdir(parents=True, exist_ok=True)
    (home / "sessions" / "sessions.json").write_text(json.dumps({key: {"session_id": sid}}))
    con = sqlite3.connect(home / "state.db")
    con.execute("CREATE TABLE sessions (id TEXT PRIMARY KEY)")
    con.execute("INSERT INTO sessions VALUES (?)", (sid,))
    con.commit()
    con.close()


def test_18_live_injection_targets_the_profile_session_from_its_own_home(core):
    """The flash profile's default routing keys agent:flash:telegram:dm:<chat>. A DM
    handled on the loop (outside the profile scope) must check THAT key against the
    flash home's session index and inject it, not consult the default home's index
    (where the key is absent, which used to send every live DM to fallback)."""
    flash = _flash_home(core)
    key = f"agent:flash:telegram:dm:{4242}"
    _session_index(flash, key, "sid-flash")
    _session_index(core.root, "agent:main:telegram:dm:1", "sid-main")
    mod, Cfg = _module()
    ctx = _InjectCtx("flash")
    secrets = {"NATS_USER": FLASH_USER, "NATS_PASS": "flash-pass", "TELEGRAM_HOME_CHANNEL": "4242"}

    async def main():
        with core.profile(flash, secrets):
            adapter = mod.NatsAdapter(Cfg(extra={"url": STATIC["url"]}), plugin_ctx=ctx)
            assert await adapter.connect() is True
        # Back on the loop, outside the scope: the inbound callback.
        route = mod._classify(adapter._routes, f"agents.bot-zeta.dm.{FLASH_USER}.comms")
        await adapter._on_route_message(
            route, FakeMsg(f"agents.bot-zeta.dm.{FLASH_USER}.comms", {"text": "ping", "id": "m-18"})
        )
        _stop(adapter)
        return adapter

    adapter = asyncio.run(main())
    assert adapter._live_session_key == key
    assert ctx.injected == [key], "live DM not injected into the profile's own session"
    assert adapter._counters.get("live_refused", 0) == 0


def test_18_default_profile_reads_os_environ_exactly_as_before(core, monkeypatch):
    """Unscoped (the default profile, multiplexed or not): identity, servers, host
    label and env enablement still come from os.environ."""
    monkeypatch.setenv("NATS_URLS", "nats://a.invalid:4222,nats://b.invalid:4222")
    monkeypatch.setenv("NATS_HOST_LABEL", "node-a")
    for multiplexed in (True, False):
        core.multiplexed = multiplexed
        mod, Cfg = _module()
        cfg = Cfg(extra=dict(STATIC))
        adapter = mod.NatsAdapter(cfg)
        assert adapter._host_label == "node-a" and adapter._bot_id == DEFAULT_USER
        assert adapter._profile_home == core.root
        assert mod._get_servers(cfg) == ["nats://a.invalid:4222", "nats://b.invalid:4222"]
        assert mod._get_creds(cfg)[1:3] == (DEFAULT_USER, "default-profile-pass")
        assert mod._env_enablement() == {"user": DEFAULT_USER}


LYRA_ENV = {
    "NATS_URLS": "nats://lyra-a.invalid:4222,nats://lyra-b.invalid:4222",
    "NATS_URL": "nats://lyra.invalid:4222",
    "NATS_HOST_LABEL": "node-a",
    "NATS_AUTHENTIK_PASSWORD_SOURCE": "vault",
}


def _connect_flash(core, mod, Cfg, secrets, extra):
    async def main():
        with core.profile(_flash_home(core), secrets):
            adapter = mod.NatsAdapter(Cfg(extra=extra))
            ok = await adapter.connect()
        _stop(adapter)
        return adapter, ok

    return asyncio.run(main())


def test_18_flash_urls_and_host_label_are_its_own_never_lyra(core, monkeypatch):
    for k, v in LYRA_ENV.items():
        monkeypatch.setenv(k, v)
    mod, Cfg = _module()
    base = {"NATS_USER": FLASH_USER, "NATS_PASS": "flash-pass"}
    extra = {"url": "nats://flash-config.invalid:4222", "default_routes": False}

    own = {
        **base,
        "NATS_URLS": "nats://flash-a.invalid:4222",
        "NATS_URL": "nats://flash.invalid:4222",
        "NATS_HOST_LABEL": "flash",
    }
    a, ok = _connect_flash(core, mod, Cfg, own, dict(extra))
    assert ok is True
    assert a._servers == ["nats://flash-a.invalid:4222"]
    assert a._url == "nats://flash.invalid:4222"
    assert a._host_label == "flash"

    a, ok = _connect_flash(core, mod, Cfg, {**base, "NATS_URL": "nats://flash.invalid:4222"}, dict(extra))
    assert ok is True and a._servers == ["nats://flash.invalid:4222"]

    a, ok = _connect_flash(core, mod, Cfg, dict(base), dict(extra))
    assert ok is True
    assert a._servers == ["nats://flash-config.invalid:4222"]
    assert a._url == "nats://flash-config.invalid:4222"
    assert a._host_label is None


@pytest.mark.parametrize("which", ["default_root", "launch_home"])
def test_18_default_and_launch_home_scopes_still_read_os_environ(core, monkeypatch, which):
    """Core reloads the primary config inside a scope stamped with the default
    root, and a named launcher's own scope is its launch home: neither is a
    secondary, so identity, servers, label and enablement stay os.environ."""
    for k, v in LYRA_ENV.items():
        monkeypatch.setenv(k, v)
    home = core.root if which == "default_root" else core.routing_home
    decoy = {
        "NATS_USER": "decoy",
        "NATS_PASS": "decoy-pass",
        "NATS_URLS": "nats://decoy.invalid:4222",
        "NATS_URL": "nats://decoy.invalid:4222",
        "NATS_HOST_LABEL": "decoy",
        "NATS_AUTHENTIK_PASSWORD_SOURCE": "file",
    }
    mod, Cfg = _module()
    cfg = Cfg(extra=dict(STATIC))
    with core.profile(home, decoy):
        seed = mod._env_enablement()
        adapter = mod.NatsAdapter(cfg)
        servers = mod._get_servers(cfg)
        creds = mod._get_creds(cfg)
    assert seed == {"url": LYRA_ENV["NATS_URL"], "user": DEFAULT_USER}
    assert adapter._identity.secondary is False and adapter._bot_id == DEFAULT_USER
    assert adapter._host_label == "node-a"
    assert servers == LYRA_ENV["NATS_URLS"].split(",")
    assert creds[:3] == (LYRA_ENV["NATS_URL"], DEFAULT_USER, "default-profile-pass")


def test_18_construct_and_connect_in_separate_scope_entries(core):
    """Core builds the adapter in one _profile_runtime_scope entry and connects it
    in another, each with a freshly built mapping (run_adapters.py). The connect
    reads that entry's values (a rotated password is used); outside any scope the
    construction-time snapshot still serves, never os.environ."""
    mod, Cfg = _module()
    flash = _flash_home(core)

    async def main():
        with core.profile(flash, {"NATS_USER": FLASH_USER, "NATS_PASS": "flash-pass-1"}):
            adapter = mod.NatsAdapter(Cfg(extra=dict(STATIC)))
        with core.profile(flash, {"NATS_USER": FLASH_USER, "NATS_PASS": "flash-pass-2"}):
            assert await adapter.connect() is True
        _stop(adapter)
        first = adapter._nc.connect_kwargs[-1]
        assert await adapter.connect(is_reconnect=True) is True  # on the loop, no scope
        _stop(adapter)
        return first, adapter._nc.connect_kwargs[-1]

    first, unscoped = asyncio.run(main())
    assert (first["user"], first["password"]) == (FLASH_USER, "flash-pass-2")
    assert (unscoped["user"], unscoped["password"]) == (FLASH_USER, "flash-pass-1")


def test_18_send_file_denies_every_profile_home_and_scoped_secret_files(core, tmp_path):
    """F1 from the flash profile, called inside its scope: the default root, a
    sibling profile, its own home and its scoped password file are all refused; a
    plain workspace file still goes."""
    pytest.importorskip("file_transfer")
    workspace = tmp_path  # holds the hermes root and the files below
    files = {
        "ok": workspace / "notes.txt",
        "default_root": core.root / "lyra-notes.txt",
        "sibling": core.root / "profiles" / "launcher" / "notes.txt",
        "own_home": _flash_home(core) / "notes.txt",
        "scoped_secret": workspace / "bus-material.dat",
    }
    for path in files.values():
        path.write_text("x")
    mod, Cfg = _module()
    flash = _flash_home(core)
    secrets = {
        "NATS_USER": FLASH_USER,
        "NATS_PASS": "flash-pass",
        "NATS_AUTHENTIK_PASSWORD_FILE": str(files["scoped_secret"]),
    }
    extra = {**STATIC, "files": {"workspace": str(workspace)}}

    async def main():
        out = {}
        with core.profile(flash, secrets):
            adapter = mod.NatsAdapter(Cfg(extra=extra))
            assert await adapter.connect() is True
            for name, path in files.items():
                try:
                    await adapter.send_file("bot-zeta", str(path))
                    out[name] = "sent"
                except RuntimeError as exc:
                    out[name] = str(exc)
        _stop(adapter)
        return out

    out = asyncio.run(main())
    assert out["ok"] == "sent", out["ok"]
    for name in ("default_root", "sibling", "own_home"):
        assert "(denied_dir)" in out[name], (name, out[name])
    assert "(denied_plugin_secret)" in out["scoped_secret"], out["scoped_secret"]
