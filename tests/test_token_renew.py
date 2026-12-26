"""``renew_command``: the plugin runs the program that keeps the token file fresh.

The command is a fixed argument list run without a shell. It never sees our stdin, its
output is never read or logged (it may name tokens), and it is killed when it overruns.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys

import pytest
from test_token_file import _good, _write, am, tf


def _py(code: str, *args) -> list:
    return [sys.executable, "-c", code, *map(str, args)]


APPEND = "import sys; open(sys.argv[1], 'a').write('x')"


def _runs(path) -> int:
    return len(path.read_text()) if path.exists() else 0


def _source(tmp_path, command, **kwargs):
    token = _write(tmp_path / "t.json", _good(expires_at=4_000_000_000))
    return tf.FileTokenSource(token, agent="vela", renewer=tf.CommandRenewer(command, **kwargs))


async def _until(condition):
    for _ in range(500):
        if condition():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("condition never held")


def test_start_runs_the_command_at_once_and_then_on_the_interval(tmp_path):
    marks = tmp_path / "marks"
    source = _source(tmp_path, _py(APPEND, marks), interval_s=0.05)

    async def run():
        await source.start()
        first = _runs(marks)
        await _until(lambda: _runs(marks) >= 3)
        await source.stop()
        stopped_at = _runs(marks)
        await asyncio.sleep(0.2)
        return first, stopped_at, _runs(marks)

    first, stopped_at, later = asyncio.run(run())
    assert first == 1 and later == stopped_at


def test_the_token_the_command_writes_is_the_one_presented(tmp_path):
    rewrite = (
        "import sys,json,os; p=sys.argv[1]; d=json.load(open(p)); d['access_token']='tok-2'; json.dump(d, open(p,'w'))"
    )
    source = _source(tmp_path, _py(rewrite, tmp_path / "t.json"), interval_s=60)

    async def run():
        await source.start()
        token = source.present()
        await source.stop()
        return token

    assert asyncio.run(run()) == "tok-2"


def test_a_failing_command_is_logged_by_exit_code_only_and_retried(tmp_path, caplog):
    fail = (
        "import sys; print('SECRET-ON-STDOUT'); print('SECRET-ON-STDERR', file=sys.stderr); "
        "open(sys.argv[1],'a').write('x'); sys.exit(3)"
    )
    marks = tmp_path / "marks"
    source = _source(tmp_path, _py(fail, marks), interval_s=0.05)

    async def run():
        await source.start()
        await _until(lambda: _runs(marks) >= 3)
        await source.stop()

    with caplog.at_level(logging.DEBUG):
        asyncio.run(run())
    warnings = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warnings) == 1 and "exit code 3" in warnings[0]  # once per outage, not once per try
    assert "SECRET" not in caplog.text
    assert source.current() == "tok-1"  # the file still works until it expires


def test_an_overrunning_command_is_killed(tmp_path, caplog):
    late = tmp_path / "late"
    slow = "import sys,time; time.sleep(1); open(sys.argv[1],'a').write('x')"
    source = _source(tmp_path, _py(slow, late), interval_s=60, timeout_s=0.2)

    async def run():
        await source.start()
        await source.stop()
        await asyncio.sleep(1.2)

    asyncio.run(run())
    assert not late.exists()
    assert "did not finish" in caplog.text


def test_a_command_that_is_not_there_does_not_stop_the_start(tmp_path, caplog):
    source = _source(tmp_path, [str(tmp_path / "no-such-program")], interval_s=60)

    async def run():
        await source.start()
        await source.stop()

    asyncio.run(run())
    assert "cannot start" in caplog.text and source.current() == "tok-1"


def _resolve(extra):
    deps = am.Deps(None, None, tf.FileTokenSource, tf.CommandRenewer)
    return am.resolve(extra.get("auth", "static"), extra, {"NATS_PASS": "x"}, "vela", deps)


@pytest.mark.parametrize("bad", ["agent-login messaging", [], [""], ["a", 3], {"a": 1}])
def test_renew_command_must_be_a_list_of_words(tmp_path, bad):
    with pytest.raises(ValueError, match="renew_command"):
        _resolve({"auth": "token_file", "token_file": str(tmp_path / "t"), "user": "vela", "renew_command": bad})


def test_renew_command_needs_token_file_sign_in():
    with pytest.raises(ValueError, match="renew_command"):
        _resolve({"auth": "static", "renew_command": ["agent-login"]})


def test_renew_command_reaches_the_source(tmp_path):
    _password, source = _resolve(
        {"auth": "token_file", "token_file": str(tmp_path / "t"), "user": "vela", "renew_command": ["true"]}
    )
    assert source._renewer.argv == ("true",)


def test_the_command_does_not_inherit_the_gateways_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("NATS_PASS", "another-profiles-password")
    monkeypatch.setenv("SOME_API_KEY", "not-for-the-helper")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    seen = tmp_path / "seen"
    dump = "import os,sys,json; json.dump(sorted(os.environ), open(sys.argv[1],'w'))"
    assert asyncio.run(tf.CommandRenewer(_py(dump, seen)).run_once())
    names = set(json.loads(seen.read_text()))
    assert {"PATH", "XDG_CONFIG_HOME"} <= names and not names & {"NATS_PASS", "SOME_API_KEY"}
