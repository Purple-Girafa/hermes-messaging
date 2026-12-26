"""Outbound correlation table for ``dm_default: session``.

the owner's rule: unsolicited agent DMs stop landing in the agent's live (Telegram)
session, but a reply to something the agent sent FROM that session comes back
into it. So every DM, reply or ask the agent sends records its correlation ids
here, per peer, with its ORIGIN: ``live`` (sent from the live session) or
``session`` (any other session, a cron, an auto-reply). The kinds:

* ``msg``: the outbound ``msg_id`` (a peer's ``in_reply_to`` cites it);
* ``ask``: the outbound ``ask_id`` (a late ask reply carries it);
* ``ctx``: the outbound ``context_id`` (a reply that keeps the thread echoes it).

An inbound DM from the SAME peer that cites a ``live`` entry goes live. One that
cites a ``session`` entry is a known answer that belongs elsewhere (session path,
no notice), so the "unknown reply" notice fires only for a reply that matches
nothing at all. Kinds never cross (a context id is never
accepted as an ``in_reply_to``), and one peer can never use another's ids.
"""

from __future__ import annotations

import json
import math
import os
import re
import stat
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

STATE_FILE = "reply_correlations.json"
#: How long a correlation stays valid: a peer answering a day later is still an answer.
TTL_S = 24 * 3600
#: Entries kept PER ORIGIN (oldest dropped first), so busy session traffic can never
#: evict what the live session sent. Three per send at most.
MAX_ENTRIES = 256
KINDS = ("msg", "ask", "ctx")
ORIGINS = ("live", "session")

_PEER_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,128}")

Key = Tuple[str, str, str]  # (peer, kind, id)
Val = Tuple[float, str]  # (recorded at, origin)


def _ok_id(value: Any) -> bool:
    return isinstance(value, str) and bool(_ID_RE.fullmatch(value))


def _ok_peer(value: Any) -> bool:
    return isinstance(value, str) and bool(_PEER_RE.fullmatch(value))


def _ok_time(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


class CorrelationStore:
    """Correlation ids of what this agent sent, per peer and origin. Not
    thread-safe: the adapter calls it from its event loop only."""

    def __init__(self, path: Optional[Path]) -> None:
        self._path = path
        self._entries: "OrderedDict[Key, Val]" = OrderedDict()

    def __len__(self) -> int:
        return len(self._entries)

    # ----- writes -----

    def record(
        self,
        peer: str,
        *,
        msg_id: Any = "",
        context_id: Any = "",
        ask_id: Any = "",
        origin: str = "live",
        now: float,
    ) -> None:
        """Remember the ids of one outbound DM/ask sent to ``peer`` from ``origin``.
        A live entry is never downgraded by a later session send reusing the id."""
        if not _ok_peer(peer) or origin not in ORIGINS:
            return
        changed = False
        for kind, value in (("msg", msg_id), ("ask", ask_id), ("ctx", context_id)):
            if _ok_id(value):
                key = (peer, kind, value)
                prev = self._entries.pop(key, None)
                live_still = prev is not None and prev[1] == "live" and 0 <= now - prev[0] < TTL_S
                self._entries[key] = (now, "live" if live_still else origin)
                changed = True
        if changed:
            self._prune(now)
            self._save()

    # ----- queries -----

    def match(
        self, peer: str, *, in_reply_to: Any = "", ask_id: Any = "", context_id: Any = "", now: float
    ) -> Optional[str]:
        """The origin (``live`` or ``session``) of what an inbound DM from ``peer``
        cites, unexpired, or None. Each inbound field is checked against its own
        kind only; a live match wins over a session match."""
        if not _ok_peer(peer):
            return None
        found: Optional[str] = None
        for kind, value in (("msg", in_reply_to), ("ask", ask_id), ("ctx", context_id)):
            if _ok_id(value):
                hit = self._entries.get((peer, kind, value))
                if hit is not None and 0 <= now - hit[0] < TTL_S:
                    if hit[1] == "live":
                        return "live"
                    found = "session"
        return found

    # ----- persistence -----

    def _prune(self, now: float) -> None:
        for key in [k for k, (at, _o) in self._entries.items() if not 0 <= now - at < TTL_S]:
            del self._entries[key]
        for origin in ORIGINS:
            mine = [k for k, (_at, o) in self._entries.items() if o == origin]
            for key in mine[: max(0, len(mine) - MAX_ENTRIES)]:
                del self._entries[key]

    def _save(self) -> None:
        if self._path is None:
            return
        rows = [[peer, kind, value, at, origin] for (peer, kind, value), (at, origin) in self._entries.items()]
        tmp = self._path.with_name(f".{self._path.name}.{os.getpid()}.tmp")
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.unlink(str(tmp))  # a leftover (or planted) temp file is never reused
            except FileNotFoundError:
                pass
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"v": 1, "entries": rows}, fh)
            os.chmod(str(tmp), 0o600)
            os.replace(str(tmp), str(self._path))
        except OSError:
            try:
                os.unlink(str(tmp))
            except OSError:
                pass

    def load(self, now: float) -> List[str]:
        """Load the table; returns warnings (never raises). A missing file is fine."""
        self._entries.clear()
        if self._path is None:
            return []
        try:
            st = os.lstat(str(self._path))
        except FileNotFoundError:
            return []
        except OSError as exc:
            return [f"nats: {STATE_FILE} unreadable ({type(exc).__name__}); starting empty"]
        if not stat.S_ISREG(st.st_mode):
            return [f"nats: {STATE_FILE} is not a regular file; ignored"]
        if stat.S_IMODE(st.st_mode) & 0o077:
            return [f"nats: {STATE_FILE} mode {oct(stat.S_IMODE(st.st_mode))} is looser than 0600; ignored"]
        try:
            fd = os.open(str(self._path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError, RecursionError) as exc:
            return [f"nats: {STATE_FILE} unreadable ({type(exc).__name__}); starting empty"]
        rows = data.get("entries") if isinstance(data, dict) else None
        if not isinstance(rows, list):
            return [f"nats: {STATE_FILE} has no entries list; starting empty"]
        kept: Dict[Key, Val] = {}
        for row in rows:
            if not (isinstance(row, list) and len(row) == 5):
                continue
            peer, kind, value, at, origin = row
            if not (_ok_peer(peer) and kind in KINDS and _ok_id(value) and origin in ORIGINS and _ok_time(at)):
                continue
            kept[(peer, kind, value)] = (float(at), origin)
        for key, val in sorted(kept.items(), key=lambda kv: kv[1][0]):
            self._entries[key] = val
        self._prune(now)
        return []
