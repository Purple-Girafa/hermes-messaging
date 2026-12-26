"""D2 identity card in the heartbeat (the docs/agent-routing.md)."""

from __future__ import annotations

import pytest
from test_adapter_behavior import _load_adapter_module

LEAKY = {"cwd", "path", "pane", "pane_id", "session_id", "host", "hostname", "pid"}


def _adapter(extra):
    mod, PlatformConfig = _load_adapter_module()
    a = mod.NatsAdapter(PlatformConfig(extra={"user": "pegasus", "url": "nats://x.invalid:4222", **extra}))
    a._user = "pegasus"
    return a


def test_card_off_by_default_keeps_the_heartbeat_unchanged():
    assert "card" not in _adapter({})._heartbeat_payload()
    assert "card" not in _adapter({"identity_card": "yes"})._heartbeat_payload()  # only literal true


def test_card_without_e2e_is_one_main_instance():
    card = _adapter({"identity_card": True})._heartbeat_payload()["card"]
    assert card == {"v": 1, "runtime": "hermes", "accepts": ["dm"], "instances": [{"handle": "main"}]}


def test_card_reports_e2e_enforcing_and_kid_but_nothing_local(tmp_path):
    pytest.importorskip("nkcodec")
    seed = tmp_path / "s.seed"
    import sys

    sys.path.insert(0, str(__import__("pathlib").Path(__file__).parent))
    import nkcodec

    seed.write_text(nkcodec.encode_seed(bytes(range(32))) + "\n")
    seed.chmod(0o600)
    a = _adapter(
        {
            "identity_card": True,
            "e2e": {
                "enabled": True,
                "seed_file": str(seed),
                "kid": "k1",
                "directory_cache_file": str(tmp_path / "c.json"),
                "peers": {"bot-zeta": {"write": True, "require_from": True}},
            },
        }
    )
    card = a._heartbeat_payload()["card"]
    assert card["e2e"] == {"enforcing": True, "kid": "k1"}
    for inst in card["instances"]:
        assert not (set(inst) & LEAKY)
