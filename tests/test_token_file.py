"""``auth: token_file``: the source and its wiring."""

import asyncio
import importlib.util
import json
import logging
import os
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

HERE = Path(__file__).resolve().parent


def _find(name: str) -> Path:
    # CI runs a flat copy; a checkout has the modules one level up.
    for base in (HERE, HERE.parent):
        if (base / name).exists():
            return base / name
    raise FileNotFoundError(name)


def _load(module: str, filename: str):
    spec = importlib.util.spec_from_file_location(module, _find(filename))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module] = mod
    spec.loader.exec_module(mod)
    return mod


tf = _load("token_file_under_test", "token_file.py")
am = _load("auth_modes_under_test", "auth_modes.py")

NOW = 1_000_000.0


def _write(path: Path, data, mode: int = 0o600) -> Path:
    path.write_text(data if isinstance(data, str) else json.dumps(data))
    os.chmod(path, mode)
    return path


def _source(path, agent: str = "vela", now: float = NOW, monotonic=lambda: 0.0):
    return tf.FileTokenSource(path, agent=agent, clock=lambda: now, monotonic=monotonic)


def _good(**over):
    return {"agent": "vela", "access_token": "tok-1", "expires_at": NOW + 60, **over}


def test_reads_token(tmp_path):
    src = _source(_write(tmp_path / "t.json", _good()))
    assert src.current() == "tok-1"
    assert src.last_error is None


@pytest.mark.parametrize("expires", [None, NOW + 1, int(NOW) + 1])
def test_accepts_no_expiry_and_future_expiry(tmp_path, expires):
    assert _source(_write(tmp_path / "t.json", _good(expires_at=expires))).current() == "tok-1"


def test_rewritten_file_is_picked_up_without_restart(tmp_path):
    path = _write(tmp_path / "t.json", _good())
    src = _source(path)
    assert src.present() == "tok-1"
    _write(path, _good(access_token="tok-2"))
    assert src.present() == "tok-2"


def test_refused_token_is_not_offered_again_until_replaced(tmp_path):
    path = _write(tmp_path / "t.json", _good())
    src = _source(path)
    src.present()
    src.invalidate()
    assert src.current() is None
    assert asyncio.run(src.refresh_now()) is False
    _write(path, _good(access_token="tok-2"))
    assert asyncio.run(src.refresh_now()) is True
    assert src.current() == "tok-2"


@pytest.mark.parametrize(
    "data, why",
    [
        (_good(expires_at=NOW), "expired"),
        (_good(expires_at="soon"), "not a number"),
        (_good(expires_at=True), "not a number"),
        ('{"agent": "vela", "access_token": "tok-1", "expires_at": NaN}', "not a number"),
        (_good(agent="lyra"), "another agent"),
        (_good(access_token=""), "no access_token"),
        (_good(access_token=7), "no access_token"),
        ("[1]", "not a JSON object"),
        ("{nope", "not valid JSON"),
        ("x" * (64 * 1024 + 1), "too large"),
    ],
)
def test_unusable_files_give_no_token(tmp_path, data, why):
    src = _source(_write(tmp_path / "t.json", data))
    assert src.current() is None
    assert why in src.last_error


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o660])
def test_group_or_other_access_is_refused(tmp_path, mode):
    src = _source(_write(tmp_path / "t.json", _good(), mode))
    assert src.current() is None
    assert "0600" in src.last_error


def test_missing_file_and_directory(tmp_path):
    for path in (tmp_path / "absent.json", tmp_path):
        src = _source(path)
        assert src.current() is None
        assert src.last_error


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFO on this platform")
def test_fifo_does_not_hang(tmp_path):
    os.mkfifo(tmp_path / "pipe", 0o600)
    assert _source(tmp_path / "pipe").current() is None


@settings(max_examples=150, deadline=None)
@given(st.binary(max_size=400))
@example(b'{"access_token": "a", "expires_at": 1e999}')
@example(b"[" * 400)
def test_any_file_content_gives_a_string_or_none_never_raises(raw):
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "t.json"
        path.write_bytes(raw)
        os.chmod(path, 0o600)
        token = _source(path).current()
        assert token is None or (isinstance(token, str) and token)


def test_refused_token_is_retried_after_a_doubling_bounded_wait(tmp_path):
    now = [0.0]
    src = _source(_write(tmp_path / "t.json", _good()), monotonic=lambda: now[0])
    gaps = []
    for _ in range(7):
        assert src.present() == "tok-1"
        src.invalidate()
        src.invalidate()  # one refusal reported twice does not double again
        start = now[0]
        while src.current() is None:
            now[0] += 1.0
        gaps.append(now[0] - start)
    assert gaps == [60, 120, 240, 480, 900, 900, 900]


def test_symlink_is_refused(tmp_path):
    (tmp_path / "link.json").symlink_to(_write(tmp_path / "t.json", _good()))
    assert _source(tmp_path / "link.json").current() is None


def test_file_owned_by_another_user_is_refused(tmp_path, monkeypatch):
    src = _source(_write(tmp_path / "t.json", _good()))
    monkeypatch.setattr(tf.os, "geteuid", lambda: os.getuid() + 1)
    assert src.current() is None
    assert "another user" in src.last_error


def test_agent_field_is_required(tmp_path):
    data = _good()
    del data["agent"]
    assert _source(_write(tmp_path / "t.json", data)).current() is None


@settings(max_examples=100, deadline=None)
@given(secret=st.text(alphabet="ABCDEFGH234567", min_size=12, max_size=40), expires=st.floats())
def test_token_is_offered_only_before_expiry_and_never_leaks(secret, expires):
    records: list = []
    handler = logging.Handler()
    handler.emit = lambda record: records.append(record.getMessage())
    root = logging.getLogger()
    level = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        with tempfile.TemporaryDirectory() as d:
            src = _source(_write(Path(d) / "t.json", _good(access_token=secret, expires_at=expires)))

            def clean():
                seen = [src.last_error or "", repr(src), str(src), *records]
                assert not any(secret in text for text in seen)

            token = src.current()
            assert (token == secret) == (expires > NOW and expires != float("inf"))
            clean()
            src.present()
            clean()
            src.invalidate()
            clean()
            src.current()
            clean()
    finally:
        root.removeHandler(handler)
        root.setLevel(level)


class _Identity(SimpleNamespace):
    def get(self, name):
        return None


def _resolve(extra, user="vela"):
    deps = am.Deps(None, None, tf.FileTokenSource)
    return am.resolve("token_file", extra, _Identity(secondary=False), user, deps)


def test_mode_builds_a_file_source(tmp_path):
    password, source = _resolve({"user": "vela", "token_file": str(tmp_path / "t.json")})
    assert password is None
    assert isinstance(source, tf.FileTokenSource)


@pytest.mark.parametrize("extra, why", [({"user": "vela"}, "token_file"), ({"token_file": "/x"}, "explicit 'user'")])
def test_mode_refuses_incomplete_config(extra, why):
    with pytest.raises(ValueError, match=why):
        _resolve(extra)


def test_unknown_mode_lists_the_modes():
    with pytest.raises(ValueError, match="token_file"):
        am.resolve("nope", {}, _Identity(secondary=False), "x", am.Deps(None, None, None))


def test_leftover_token_file_under_another_mode_is_refused():
    with pytest.raises(ValueError, match="token_file is set"):
        am.resolve("static", {"token_file": "/x"}, _Identity(secondary=False), "x", am.Deps(None, None, None))


def test_token_file_is_a_protected_secret_file(tmp_path):
    if not (Path(__file__).resolve().parent.parent / "file_transfer.py").is_file():
        pytest.skip("this copy has no file transfer")
    ft = _load("file_transfer_for_token_file", "file_transfer.py")
    path = str(tmp_path / "t.json")
    assert path in ft.plugin_secret_files({"token_file": path}, {}, str(tmp_path))
