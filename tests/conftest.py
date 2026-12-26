"""Anchors pytest rootdir at tests/ so collection never walks up into the repo
root package (whose __init__.py imports the Hermes runtime `gateway.*` modules,
unavailable in CI). The contract test is self-contained and imports only
stdlib + jsonschema + referencing.
"""

import os
import tempfile

# The adapter persists conversation logs and the digest queue under
# $HERMES_HOME/nats. Point it at a throwaway dir so a local test run never
# writes into a real Hermes home.
os.environ["HERMES_HOME"] = tempfile.mkdtemp(prefix="hermes-nats-test-")
# a host Telegram home would turn on the default routing in every test.
os.environ.pop("TELEGRAM_HOME_CHANNEL", None)
os.environ.pop("TELEGRAM_HOME_CHANNEL_THREAD_ID", None)

# R1 (outbound redaction) is fail-closed in production: if Hermes'
# `agent.redact.redact_for_egress` cannot be imported, the adapter REFUSES the
# send. This suite runs as a flat copy of the repo with no Hermes tree, so every
# test here gets an injected pass-through scrubber - which means a green suite
# proves the plumbing, NOT that the real scrubber is wired up. The real
# reference is exercised by tests/test_outbound_redact.py against $HERMES_ROOT;
# the default (uninjected) resolution path is asserted only when NATS_R1_REAL=1,
# i.e. on a host that actually runs Hermes.
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

import pytest  # noqa: E402

_REPO = Path(__file__).resolve().parent.parent
if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))


@pytest.fixture(autouse=True)
def _stub_egress_scrubber(request, monkeypatch):
    """Keep the CI suite independent of a Hermes install. See the note above.

    The stub only fills the DEFAULT resolution path: an injected scrubber (the
    normal case in `tests/test_outbound_redact.py`) still wins, because a stub
    that overrides injection would silently replace the thing under test. Tests
    that need the real import path to fail - the fail-closed proofs - carry
    `@pytest.mark.real_resolve` and block the import themselves.
    """
    if os.environ.get("NATS_R1_REAL") or request.node.get_closest_marker("real_resolve"):
        yield
        return
    import outbound_redact as _or

    def _resolve(self):
        return self._injected if self._injected is not None else (lambda text: str(text))

    monkeypatch.setattr(_or.OutboundRedactor, "_resolve", _resolve, raising=True)
    yield


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "real_resolve: do not inject the stub egress scrubber (fail-closed proofs)",
    )


@pytest.fixture(autouse=True)
def _fresh_live_registry():
    """every adapter.py copy shares one process-wide live-adapter registry (it
    has to survive Hermes re-importing the plugin). Tests load many copies, so start
    each test with it empty; a leftover adapter would otherwise answer for a test
    that expects "not connected"."""
    reg = sys.modules.get("hermes_plugin_nats_live_registry")
    if reg is not None:
        for name in ("by_home", "turn_trackers"):
            if name in reg.__dict__:
                reg.__dict__[name].clear()
    yield
