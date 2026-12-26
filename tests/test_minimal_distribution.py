"""The plugin without its fleet-only modules: messages, asks and the directory still work.

A public copy of the plugin ships without E2E, files, app-password sign-in and elevation notices.
Each module is made unimportable here (``sys.modules[name] = None``), then the adapter is loaded
fresh, so this fails if ``adapter.py`` starts to need one of them.
"""

from __future__ import annotations

import asyncio
import sys

import pytest
from test_adapter_behavior import FakeMsg
from test_delivery import _adapter

#: Modules a public copy leaves out.
OPTIONAL = (
    "agent_keys_signing",
    "auth_authentik",
    "e2e",
    "e2e_directory",
    "e2e_stamp",
    "e2e_wire",
    "elevation_notify",
    "file_transfer",
    "nkcodec",
    "object_files",
    "site_defaults",
)
PEER = "atlas"


class Nc:
    def __init__(self):
        self.published = []
        self.is_connected = True

    async def publish(self, subject, data, headers=None):
        self.published.append((subject, data))

    async def flush(self):
        pass


@pytest.fixture
def minimal(monkeypatch):
    for name in OPTIONAL:
        monkeypatch.setitem(sys.modules, name, None)
    # adapter.py also loads some siblings by path; refuse that too.
    real = __import__("importlib.util").util.spec_from_file_location

    def spec_from_file_location(name, location, *args, **kwargs):
        if str(location).rsplit("/", 1)[-1].removesuffix(".py") in OPTIONAL:
            raise FileNotFoundError(location)
        return real(name, location, *args, **kwargs)

    monkeypatch.setattr("importlib.util.spec_from_file_location", spec_from_file_location)
    mod, adapter, _state = _adapter()
    adapter._nc = Nc()
    adapter._loop = None
    return mod, adapter


async def _inbound(mod, adapter, subject, payload):
    msg = FakeMsg(subject, payload)
    for route in adapter._routes:
        if mod._subject_matches(route.subject, subject):
            await adapter._on_route_message(route, msg)


def test_the_optional_parts_are_really_absent(minimal):
    mod, _adapter_ = minimal
    assert (mod._e2e_wire, mod._ft, mod._of, mod.TokenSource) == (None, None, None, None)


def test_a_direct_message_goes_out_and_comes_in(minimal):
    mod, adapter = minimal

    async def run():
        await adapter.publish_dm(PEER, "hello")
        await _inbound(mod, adapter, f"agents.{PEER}.dm.{adapter._user}.note", {"text": "hi back", "from": PEER})

    asyncio.run(run())
    subject, data = adapter._nc.published[0]
    assert subject.startswith(f"agents.{adapter._user}.dm.{PEER}.") and b"hello" in data
    assert "hi back" in str(adapter._plugin_ctx.injected)


def test_a_question_gets_its_answer(minimal):
    mod, adapter = minimal

    async def run():
        asked = asyncio.ensure_future(adapter.ask(PEER, "what is 2+2?", 5))
        while not adapter._nc.published:
            await asyncio.sleep(0.01)
        msg_id = mod.json.loads(adapter._nc.published[0][1])["msg_id"]
        reply = {"text": "4", "from": PEER, "in_reply_to": msg_id}
        await _inbound(mod, adapter, f"agents.{PEER}.dm.{adapter._user}.reply", reply)
        return await asked

    answer = asyncio.run(run())
    assert (answer["outcome"], answer["text"], answer["from"]) == ("reply", "4", PEER)


def test_the_directory_lists_a_peer_that_sent_a_heartbeat(minimal):
    mod, adapter = minimal
    assert adapter._peers.record_heartbeat(f"agents.{PEER}.heartbeat", {"version": "1.0", "hostname": "host-a"})
    mod._set_active_adapter(adapter)
    assert PEER in mod.nats_peers_tool({})


@pytest.mark.parametrize("configured", [False, True])
def test_a_missing_e2e_module_is_mentioned_only_when_e2e_was_asked_for(minimal, caplog, configured):
    caplog.clear()
    block = {"enabled": True, "peers": {PEER: {"write": True}}}
    _mod, adapter, _state = _adapter(extra={"e2e": block} if configured else None)
    said = [r.getMessage() for r in caplog.records if "e2e" in r.getMessage()]
    assert bool(adapter._e2e_unavailable) is configured
    assert said == ([f"[nats] {adapter._e2e_unavailable}"] if configured else [])


def test_the_reply_path_send_works_without_the_optional_modules(minimal):
    _mod, adapter = minimal
    result = asyncio.run(adapter.send(PEER, "a reply"))
    assert result.success, result
    subject, data = adapter._nc.published[0]
    assert subject.startswith(f"agents.{adapter._user}.dm.{PEER}.") and b"a reply" in data


@pytest.mark.parametrize(
    ("extra", "missing"),
    [({"user": PEER}, "platforms.nats.url"), ({"url": "nats://nats.example.invalid:4222"}, "platforms.nats.user")],
)
def test_server_and_user_are_required_and_have_no_default(minimal, monkeypatch, extra, missing):
    mod, _ = minimal
    for name in ("NATS_URL", "NATS_URLS", "NATS_USER"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NATS_PASS", "not-a-real-password")
    PlatformConfig = type(_.config)
    with pytest.raises(ValueError, match=missing.replace(".", "[.]")):
        mod._get_creds(PlatformConfig(extra=extra))
    assert mod.validate_config(PlatformConfig(extra=extra)) is False


def test_a_configured_server_and_user_are_used_as_given(minimal, monkeypatch):
    mod, adapter = minimal
    for name in ("NATS_URL", "NATS_URLS", "NATS_USER"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NATS_PASS", "not-a-real-password")
    config = type(adapter.config)(extra={"url": "nats://nats.example.invalid:4222", "user": PEER})
    assert mod._get_creds(config)[:2] == ("nats://nats.example.invalid:4222", PEER)


@pytest.mark.parametrize(
    "forged",
    [{"headers": {"Nats-Stream": "s", "Nats-Sequence": "1"}}, {"reply": "$JS.ACK.s.c.1.1.1.0.0"}],
)
def test_a_frame_replayed_by_jetstream_is_dropped_without_file_transfer(minimal, forged):
    mod, adapter = minimal
    assert mod._of is None
    for subject in (f"agents.{PEER}.dm.{adapter._user}.note", f"agents.{PEER}.heartbeat"):
        msg = FakeMsg(subject, {"text": "forged", "from": PEER}, reply=forged.get("reply", ""))
        msg.headers = forged.get("headers")

        async def run(msg=msg, subject=subject):
            if subject.endswith(".heartbeat"):
                await adapter._heartbeat_cb(msg)
                return
            for route in adapter._routes:
                if mod._subject_matches(route.subject, subject):
                    await adapter._on_route_message(route, msg)

        asyncio.run(run())
    assert adapter._plugin_ctx.injected == [] and adapter.handled_events == []
    mod._set_active_adapter(adapter)
    assert PEER not in mod.nats_peers_tool({})
