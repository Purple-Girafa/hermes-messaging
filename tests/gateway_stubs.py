"""Hermes gateway stubs that record what the adapter reports (``fatal_errors``), and the loader for them."""

import importlib.util
import sys
import types
from pathlib import Path


def _install_gateway_stubs():
    gateway = types.ModuleType("gateway")
    platforms = types.ModuleType("gateway.platforms")
    base = types.ModuleType("gateway.platforms.base")
    session = types.ModuleType("gateway.session")
    config = types.ModuleType("gateway.config")

    class BasePlatformAdapter:
        def __init__(self, cfg, platform):
            self.config = cfg
            self.platform = platform
            self.fatal_errors = []

        async def handle_message(self, event):
            pass

        def _mark_connected(self):
            pass

        def _mark_disconnected(self):
            pass

        def _set_fatal_error(self, kind, msg, retryable=False):
            self.fatal_errors.append((kind, msg, retryable))

    class SendResult:
        def __init__(self, success, error=None, retryable=False, raw_response=None):
            self.success = success
            self.error = error
            self.retryable = retryable
            self.raw_response = raw_response

    class MessageEvent:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    class MessageType:
        TEXT = "text"

    class SessionSource:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    class PlatformConfig:
        def __init__(self, enabled=True, extra=None):
            self.enabled = enabled
            self.extra = extra or {}

    class Platform:
        def __init__(self, name):
            self.name = name

    base.BasePlatformAdapter = BasePlatformAdapter
    base.SendResult = SendResult
    base.MessageEvent = MessageEvent
    base.MessageType = MessageType
    session.SessionSource = SessionSource
    config.PlatformConfig = PlatformConfig
    config.Platform = Platform

    sys.modules["gateway"] = gateway
    sys.modules["gateway.platforms"] = platforms
    sys.modules["gateway.platforms.base"] = base
    sys.modules["gateway.session"] = session
    sys.modules["gateway.config"] = config
    return PlatformConfig


def _load_adapter_module():
    PlatformConfig = _install_gateway_stubs()
    test_dir = Path(__file__).parent
    adapter_path = test_dir / "adapter.py"
    if not adapter_path.exists():
        adapter_path = test_dir.parent / "adapter.py"
    spec = importlib.util.spec_from_file_location("adapter_under_test", adapter_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, PlatformConfig
