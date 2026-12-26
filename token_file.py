"""``auth: token_file``: present an access token that another program keeps fresh.

For an agent that has no app password: the access
page's ``agent-login`` helper writes the token file and refreshes it. This source
only READS it, on every CONNECT, so a rewritten file is picked up without a
restart. It never refreshes, prompts or logs the token itself. With
``renew_command`` it also runs the program that does (:class:`CommandRenewer`).

It offers the same surface the adapter uses on ``TokenSource``: ``start``,
``stop``, ``current``, ``present``, ``invalidate``, ``refresh_now`` and
``last_error``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import os
import stat
import subprocess
import time
from pathlib import Path
from typing import Callable, Optional, Sequence, Union

logger = logging.getLogger(__name__)

_MAX_BYTES = 64 * 1024
REFUSED_RETRY_MIN_S = 60.0
REFUSED_RETRY_MAX_S = 900.0


class _Unusable(Exception):
    """Why the file cannot be used, in our own words (never its content)."""


#: What the renew command inherits. Nothing else: the gateway's environment holds
#: other credentials, and in a multiplexed gateway another profile's.
_ENV_NAMES = frozenset(
    "PATH HOME USER LOGNAME LANG LC_ALL LC_CTYPE TMPDIR TZ SSL_CERT_FILE SSL_CERT_DIR "
    "HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy".split()
)
_ENV_PREFIXES = ("XDG_", "ACCESS_PAGE_", "AGENT_LOGIN_")


def _command_env() -> dict:
    return {k: v for k, v in os.environ.items() if k in _ENV_NAMES or k.startswith(_ENV_PREFIXES)}


class CommandRenewer:
    """Run ``argv`` now and then every ``interval_s``; it keeps the token file fresh.

    No shell, no stdin, and its output is discarded unread: it may name tokens.
    The program decides whether anything needs renewing, so running it often is
    cheap. Failures are logged once per outage, by exit code.
    """

    def __init__(self, argv: Sequence[str], *, interval_s: float = 60.0, timeout_s: float = 15.0) -> None:
        self.argv = tuple(argv)
        self._interval_s = interval_s
        self._timeout_s = timeout_s
        self._task: Optional[asyncio.Task] = None
        self._failing = False

    async def run_once(self) -> bool:
        try:
            proc = await asyncio.create_subprocess_exec(
                *self.argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=_command_env(),
            )
        except (OSError, ValueError) as exc:
            return self._failed(f"cannot start ({type(exc).__name__})")
        try:
            code = await asyncio.wait_for(proc.wait(), self._timeout_s)
        except asyncio.TimeoutError:
            return self._failed(f"did not finish within {self._timeout_s:g} s")
        finally:
            if proc.returncode is None:  # overrun, or we are being stopped
                proc.kill()
                await proc.wait()
        if code != 0:
            return self._failed(f"exit code {code}; a person may have to sign in again")
        if self._failing:
            logger.info("[nats] renew_command works again")
        self._failing = False
        return True

    def _failed(self, why: str) -> bool:
        if not self._failing:
            logger.warning("[nats] renew_command failed: %s", why)
        self._failing = True
        return False

    async def start(self) -> None:
        """One run before returning, so the first connect reads a fresh file."""
        await self.stop()
        await self.run_once()
        self._task = asyncio.get_running_loop().create_task(self._loop())

    async def _loop(self) -> None:
        while True:
            await asyncio.sleep(self._interval_s)
            await self.run_once()

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is None:
            return
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


class FileTokenSource:
    def __init__(
        self,
        path: Union[str, Path],
        *,
        agent: str,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
        renewer: Optional[CommandRenewer] = None,
    ) -> None:
        self._renewer = renewer
        self._path = Path(path).expanduser()
        self._agent = agent
        self._clock = clock
        self._monotonic = monotonic
        self._last_error: Optional[str] = None
        self._last_presented: Optional[str] = None
        # A token the server refused: held back until the file changes it, or
        # until the retry time (the refusal may be the server's passing fault).
        self._refused: Optional[str] = None
        self._retry_at = 0.0
        self._retry_gap = 0.0

    def __repr__(self) -> str:
        return f"FileTokenSource(agent={self._agent!r})"

    @property
    def last_error(self) -> Optional[str]:
        return self._last_error

    def current(self) -> Optional[str]:
        """The token in the file now, or None when it cannot be used."""
        try:
            token = self._read()
        except _Unusable as exc:
            self._last_error = str(exc)
            return None
        if token == self._refused and self._monotonic() < self._retry_at:
            self._last_error = "the server refused this token; will retry later or when the file changes"
            return None
        self._last_error = None
        return token

    def present(self) -> Optional[str]:
        token = self.current()
        self._last_presented = token
        return token

    def invalidate(self) -> None:
        token = self._last_presented
        if token is None:
            return
        if token != self._refused:
            self._refused, self._retry_gap = token, 0.0
        elif self._monotonic() < self._retry_at:
            return  # the same refusal reported twice
        self._retry_gap = min(self._retry_gap * 2, REFUSED_RETRY_MAX_S) or REFUSED_RETRY_MIN_S
        self._retry_at = self._monotonic() + self._retry_gap

    async def refresh_now(self) -> bool:
        if self._renewer is not None:
            await self._renewer.run_once()
        return self.current() is not None

    async def start(self) -> None:
        if self._renewer is not None:
            await self._renewer.start()
        self.current()

    async def stop(self) -> None:
        if self._renewer is not None:
            await self._renewer.stop()

    def _read(self) -> str:
        try:
            # O_NONBLOCK: a FIFO at this path must not hang the event loop.
            # O_NOFOLLOW: the helper writes a regular file, never a link.
            flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(self._path, flags)
        except OSError as exc:
            raise _Unusable(f"cannot open token file ({type(exc).__name__}); sign in again") from None
        try:
            with os.fdopen(fd, "rb") as fh:
                info = os.fstat(fh.fileno())
                if not stat.S_ISREG(info.st_mode):
                    raise _Unusable("token file is not a regular file")
                if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                    raise _Unusable("token file belongs to another user")
                if info.st_mode & 0o077:
                    raise _Unusable(f"token file must be 0600, found {info.st_mode & 0o777:#o}")
                raw = fh.read(_MAX_BYTES + 1)
        except OSError as exc:
            raise _Unusable(f"cannot read token file ({type(exc).__name__})") from None
        if len(raw) > _MAX_BYTES:
            raise _Unusable("token file is too large")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            raise _Unusable("token file is not valid JSON") from None
        if not isinstance(data, dict):
            raise _Unusable("token file is not a JSON object")
        if data.get("agent") != self._agent:
            raise _Unusable("token file belongs to another agent")
        token = data.get("access_token")
        if not isinstance(token, str) or not token.strip():
            raise _Unusable("token file has no access_token")
        expires = data.get("expires_at")
        if expires is not None:
            if isinstance(expires, bool) or not isinstance(expires, (int, float)):
                raise _Unusable("token file expires_at is not a number")
            if isinstance(expires, float) and not math.isfinite(expires):
                raise _Unusable("token file expires_at is not a number")
            if expires <= self._clock():
                raise _Unusable("token in the token file has expired; sign in again")
        return token.strip()
