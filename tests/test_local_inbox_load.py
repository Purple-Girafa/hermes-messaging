"""the chat registry must load the way the gateway loads the plugin."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PACKAGE = "nats_platform_under_test"
# The helpers that install the core stand-ins. Copied to a private directory so
# the test directory itself (a flat plugin copy in CI) never reaches the path.
STUB_SOURCES = ("test_adapter_behavior.py", "nats_cb_contract.py")


def _plugin_dir() -> Path:
    """The directory holding the plugin modules: CI's flat copy, or the checkout."""
    for candidate in (TESTS_DIR, TESTS_DIR.parent):
        if (candidate / "adapter.py").is_file():
            return candidate
    raise AssertionError(f"no adapter.py next to {TESTS_DIR}")


def test_adapter_loads_the_chat_registry_as_a_package(tmp_path: Path) -> None:
    pkg = tmp_path / PACKAGE
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    for source in _plugin_dir().glob("*.py"):
        shutil.copy(source, pkg / source.name)
    stubs = tmp_path / "core_stubs"
    stubs.mkdir()
    for name in STUB_SOURCES:
        shutil.copy(TESTS_DIR / name, stubs / name)

    code = f"""
import importlib, sys
sys.path.insert(0, {str(stubs)!r})
from test_adapter_behavior import _install_gateway_stubs

_install_gateway_stubs()
sys.path.insert(0, {str(tmp_path)!r})
adapter = importlib.import_module({PACKAGE + ".adapter"!r})
assert adapter._li is not None, "chat registry module did not load"
book = adapter._li.LocalSessions()
assert type(book).__name__ == "LocalSessions"
print("loaded")
"""
    done = subprocess.run(
        [sys.executable, "-I", "-c", code],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    assert done.returncode == 0, f"gateway-style plugin load failed:\n{done.stderr[-2000:]}"
    assert "loaded" in done.stdout
