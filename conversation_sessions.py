"""Per-conversation NATS sessions.

A peer opens a conversation by sending a session frame whose ``to_path`` names a
session of this agent other than ``main``: ``<self>/<label>/<name>``. The adapter
then dispatches it into its own Hermes session, keyed like any other peer
session, with ``chat_id = <peer>`` (the ACL-authentic subject sender) and
``thread_id = "sess/<name>"``. It never goes into the live (Telegram) session.

This module holds the pure decisions: the config switch, the registry of open
names (owner, opened, last seen), its caps, idle expiry and persistence. It reads
no clock (callers pass ``now``, wall-clock seconds, because the registry survives
a restart) and does no network I/O.

Rules:
"""

from __future__ import annotations

import json
import math
import os
import re
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

#: Same grammar as session_messaging (kept local: this module must load alone).
_AGENT_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_SESSION_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")

#: The live/main session handle: never a conversation.
RESERVED = "main"
#: thread_id prefix. A ``/`` never appears in a context-id thread
#: (``_CONTEXT_ID_RE``), so a conversation key cannot collide with one.
THREAD_PREFIX = "sess/"
#: The capability a card lists so senders may address unlisted names.
CAPABILITY = "session_open"

NOTICE_KIND = "elevation_outcome"
NOTICE_TOPIC = "elevation"

DEFAULT_IDLE_TTL_S = 24 * 3600
#: Conservative until a concurrency guard exists: 16 parallel turns would swamp
#: the few local LLM slots a profile actually has.
DEFAULT_MAX_SESSIONS = 8
DEFAULT_MAX_PER_PEER = 2
DEFAULT_OPENS_PER_PEER = 4
DEFAULT_OPENS_WINDOW_S = 600
DEFAULT_NOTICE_SENDERS: Tuple[str, ...] = ()  # the adapter adds this installation's own
#: The only keys parse_config reads inside a mapping; anything else is a typo
#: and earns one warning -- a misspelled opt-out must not stay silent.
SESSION_OPEN_KEYS = (
    "enabled",
    "idle_ttl_s",
    "max_sessions",
    "max_per_peer",
    "opens_per_peer",
    "opens_window_s",
    "notice_senders",
)

#: The card lists ``main`` plus the open names; heartbeat consumers read at most
#: 32 instances, so the total cap stops at 31.
MAX_SESSIONS_LIMIT = 31
#: Peers whose open-rate window is remembered (least recently seen go first).
MAX_RATE_PEERS = 256

STATE_FILE = "conversation_sessions.json"

#: Elevation request ids bound to the conversation that asked.
#: An outcome may pend up to approval_ttl (max 86400 s); 25 h covers it.
REQUEST_TTL_S = 25 * 3600
MAX_REQUEST_BINDINGS = 64
#: In-flight elevation calls per conversation opening. A bound on a
#: misbehaving model, not a rate: each call settles or releases its mark.
MAX_IN_FLIGHT_PER_OPENING = 8
#: How long a NON-blocking call's mark lives: its outcome, if it
#: beats the call home, does so within seconds. A blocking ``wait_for_outcome`` call
#: keeps REQUEST_TTL_S (the approval service waits up to approval_ttl, 86400 s).
MARK_TTL_S = 120.0
_REQUEST_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,128}")

REFUSALS = (
    "reserved",
    "bad_name",
    "not_owner",
    "cap_total",
    "cap_peer",
    "open_rate",
    "unauthorized",
    "service_sender",
)


@dataclass(frozen=True)
class Config:
    #: On by default; ``enabled: false`` is the opt-out (no registry at all).
    enabled: bool = True
    idle_ttl_s: int = DEFAULT_IDLE_TTL_S
    max_sessions: int = DEFAULT_MAX_SESSIONS
    max_per_peer: int = DEFAULT_MAX_PER_PEER
    opens_per_peer: int = DEFAULT_OPENS_PER_PEER
    opens_window_s: int = DEFAULT_OPENS_WINDOW_S
    notice_senders: Tuple[str, ...] = DEFAULT_NOTICE_SENDERS


def _bounded_int(raw: Any, default: int, lo: int, hi: int, name: str, warnings: List[str]) -> int:
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, int):
        warnings.append(f"nats: session_open.{name} must be an integer; using {default}")
        return default
    if raw < lo or raw > hi:
        clamped = min(max(raw, lo), hi)
        warnings.append(f"nats: session_open.{name}={raw} is outside [{lo}, {hi}]; using {clamped}")
        return clamped
    return raw


def parse_config(raw: Any, default_senders: Tuple[str, ...] = DEFAULT_NOTICE_SENDERS) -> Tuple[Config, List[str]]:
    """``session_open`` from the platform extra: absent or true = on (the default);
    false or malformed = off.

    Inside a mapping, a missing ``enabled`` means ON (the default); ``true``
    (exactly the boolean) means ON; ``false`` and the recognized off literals
    (``"false"``, ``"no"``, ``"off"``, ``"0"``, ``0``) mean OFF quietly. A present
    but empty ``enabled`` (a null value) is OFF with a warning: it is neither an
    opt-out nor an opt-in, so it fails safe. Any other value -- including the
    YAML string ``"true"`` -- is off with ONE warning: the default must be a real
    boolean, so a misspelled VALUE can never turn sessions on, while a typo'd
    opt-out fails safe to off instead of silently staying on. A misspelled KEY
    (e.g. ``enabeld``) is a different case: it is ignored with ONE warning naming
    the unknown keys, and the enabled state is decided from the real ``enabled``
    key (missing = ON). A malformed non-dict (a string, a number, a list) is off,
    with a warning; ``None`` (absent) is quietly on and ``False`` (the opt-out) is
    quietly off.
    """
    warnings: List[str] = []
    if raw is True or raw is None:
        return Config(enabled=True, notice_senders=tuple(default_senders)), warnings
    if not isinstance(raw, dict):
        if raw is not False:
            warnings.append("nats: session_open must be true/false or a mapping; conversation sessions are off")
        return Config(enabled=False), warnings
    enabled = raw.get("enabled")
    if enabled is None:
        if "enabled" in raw:
            # 'enabled:' present but empty (null): neither an opt-in nor an opt-out,
            # so fail safe to off with a warning; a missing key stays the default ON.
            enabled = False
            warnings.append("nats: session_open.enabled is empty; conversation sessions are off")
        else:
            enabled = True
    elif enabled is not True and enabled not in (False, "false", "no", "off", "0", 0):
        warnings.append("nats: session_open.enabled must be true/false; conversation sessions are off")
        return Config(enabled=False), warnings
    unknown = [k for k in raw if k not in SESSION_OPEN_KEYS]
    if unknown:
        named = ", ".join(repr(k) for k in sorted(unknown, key=repr))
        warnings.append(f"nats: session_open has unknown keys: {named}; ignoring them")
    ttl = _bounded_int(raw.get("idle_ttl_s"), DEFAULT_IDLE_TTL_S, 60, 30 * 24 * 3600, "idle_ttl_s", warnings)
    total = _bounded_int(raw.get("max_sessions"), DEFAULT_MAX_SESSIONS, 1, MAX_SESSIONS_LIMIT, "max_sessions", warnings)
    per_peer = _bounded_int(
        raw.get("max_per_peer"), min(DEFAULT_MAX_PER_PEER, total), 1, total, "max_per_peer", warnings
    )
    opens = _bounded_int(raw.get("opens_per_peer"), DEFAULT_OPENS_PER_PEER, 1, 64, "opens_per_peer", warnings)
    window = _bounded_int(raw.get("opens_window_s"), DEFAULT_OPENS_WINDOW_S, 1, 24 * 3600, "opens_window_s", warnings)
    senders_raw = raw.get("notice_senders", list(default_senders))
    senders: Tuple[str, ...]
    if isinstance(senders_raw, list) and all(isinstance(s, str) and _AGENT_RE.fullmatch(s) for s in senders_raw):
        senders = tuple(dict.fromkeys(senders_raw))
    else:
        warnings.append("nats: session_open.notice_senders must be a list of agent names; using none")
        senders = ()
    if enabled is not True:
        return Config(enabled=False), warnings
    return Config(True, ttl, total, per_peer, opens, window, senders), warnings


def thread_id_for(name: str) -> str:
    return THREAD_PREFIX + name


def name_from_thread(thread_id: Any) -> Optional[str]:
    """The conversation name a ``thread_id`` carries, or None (not a conversation)."""
    if not isinstance(thread_id, str) or not thread_id.startswith(THREAD_PREFIX):
        return None
    name = thread_id[len(THREAD_PREFIX) :]
    return name if _SESSION_RE.fullmatch(name) and name != RESERVED else None


def valid_name(name: Any) -> bool:
    return isinstance(name, str) and _SESSION_RE.fullmatch(name) is not None and name != RESERVED


@dataclass
class _Entry:
    owner: str
    opened: float
    last_seen: float


class Registry:
    """The open conversation names of one adapter. Not thread-safe: the adapter
    calls it from its event loop only (tools read through ``owner_of`` and
    ``entries``, which never mutate)."""

    def __init__(self, cfg: Config, path: Optional[Path] = None) -> None:
        self.cfg = cfg
        self._path = path
        self._entries: "OrderedDict[str, _Entry]" = OrderedDict()
        self._opens: "OrderedDict[str, List[float]]" = OrderedDict()
        #: request_id -> (name, owner, the conversation's opened stamp, bound at)
        self._requests: "OrderedDict[str, Tuple[str, str, float, float]]" = OrderedDict()
        #: elevation calls IN FLIGHT from a conversation, keyed by its exact
        #: opening (name, owner, opened). Each is [marked at, the request_id an early
        #: outcome claimed it for (or None), the notice sender that may claim it, the
        #: requested role, its ttl]. In memory only: a restart drops them and an early
        #: outcome then takes the main path, as before.
        self._in_flight: Dict[Tuple[str, str, float], List[List[Any]]] = {}
        self.stats: Dict[str, int] = {"opened": 0, "expired": 0, "refused": 0}

    # ----- queries (never mutate) -----

    def owner_of(self, name: str, now: float) -> Optional[str]:
        e = self._entries.get(name)
        if e is None or self._idle(e, now):
            return None
        return e.owner

    def entries(self, now: float) -> List[Tuple[str, str]]:
        """(name, owner) of every live conversation, in opening order."""
        # A snapshot: tool threads read this while the adapter loop may mutate it.
        return [(n, e.owner) for n, e in list(self._entries.items()) if not self._idle(e, now)]

    def count(self) -> int:
        return len(self._entries)

    def notice_owner(self, request_id: Any, name: str, now: float) -> Optional[str]:
        """The owner an elevation outcome for ``request_id`` may be delivered to in
        ``name``: only when that request was bound to this very conversation (same
        name, same owner, same opening) less than REQUEST_TTL_S ago. A name that
        expired and was reopened, by anyone, is a different conversation."""
        if not isinstance(request_id, str):
            return None
        b = self._requests.get(request_id)
        e = self._entries.get(name)
        if b is None or e is None or self._idle(e, now):
            return None
        b_name, b_owner, b_opened, b_at = b
        if b_name != name or b_owner != e.owner or b_opened != e.opened or not 0 <= now - b_at < REQUEST_TTL_S:
            return None
        return e.owner

    # ----- decisions -----

    def admit(self, name: Any, peer: str, now: float) -> Tuple[str, str]:
        """A frame from ``peer`` for conversation ``name``.

        ``("resume", "")`` existing and owned by ``peer``; ``("open", "")`` created;
        ``("refused", reason)`` with reason in REFUSALS. Never evicts.
        """
        self.expire(now)
        if name == RESERVED:
            return self._refuse("reserved")
        if not valid_name(name) or not _AGENT_RE.fullmatch(peer or ""):
            return self._refuse("bad_name")
        e = self._entries.get(name)
        if e is not None:
            if e.owner != peer:
                return self._refuse("not_owner")
            e.last_seen = max(e.last_seen, now)
            self._save()
            return "resume", ""
        if len(self._entries) >= self.cfg.max_sessions:
            return self._refuse("cap_total")
        if sum(1 for x in self._entries.values() if x.owner == peer) >= self.cfg.max_per_peer:
            return self._refuse("cap_peer")
        window = self._opens.pop(peer, [])
        window = [t for t in window if 0 <= now - t < self.cfg.opens_window_s]
        if len(window) >= self.cfg.opens_per_peer:
            self._remember_opens(peer, window)
            return self._refuse("open_rate")
        window.append(now)
        self._remember_opens(peer, window)
        self._entries[name] = _Entry(owner=peer, opened=now, last_seen=now)
        self.stats["opened"] += 1
        self._save()
        return "open", ""

    def bind_request(self, request_id: Any, name: str, owner: str, now: float) -> bool:
        """Record that ``owner``'s live conversation ``name`` asked for elevation
        ``request_id`` (its notify_to was this conversation's address). Settles one
        in-flight mark: the one an early outcome claimed for this id, else the oldest
        unclaimed one."""
        if not isinstance(request_id, str) or not _REQUEST_ID_RE.fullmatch(request_id):
            return False
        e = self._entries.get(name)
        if e is None or e.owner != owner or self._idle(e, now):
            return False
        marks = self._live_marks((name, owner, e.opened), now)
        claimed = [m for m in marks if m[1] == request_id]
        unclaimed = [m for m in marks if m[1] is None]
        if claimed or unclaimed:
            marks.remove((claimed or unclaimed)[0])
        self._requests.pop(request_id, None)
        self._requests[request_id] = (name, owner, e.opened, now)
        self._prune_requests(now)
        self._save()
        return True

    # ----- elevation calls in flight -----

    def _live_marks(self, key: Tuple[str, str, float], now: float) -> List[List[Any]]:
        """This opening's marks, each aged out at its own ttl (a call that never
        settled: a crashed tool, a lost post hook, a later hook that blocked it)."""
        marks = [m for m in self._in_flight.get(key, []) if 0 <= now - m[0] < m[4]]
        if marks:
            self._in_flight[key] = marks
        else:
            self._in_flight.pop(key, None)
        return self._in_flight.get(key, [])

    def mark_in_flight(
        self,
        name: str,
        owner: str,
        now: float,
        *,
        sender: Optional[str] = None,
        role: Optional[str] = None,
        blocking: bool = False,
    ) -> bool:
        """An elevation call left ``owner``'s live conversation ``name`` with this
        conversation's own notify_to (the pre_tool_call hook). Only an outcome from
        ``sender`` (the notice identity of the server that was called) for ``role``
        may claim it. False when there is no such live
        conversation, or the call names no sender or role."""
        if not isinstance(sender, str) or not sender or not isinstance(role, str) or not role:
            return False
        e = self._entries.get(name)
        if e is None or e.owner != owner or self._idle(e, now):
            return False
        key = (name, owner, e.opened)
        marks = self._live_marks(key, now)
        if len(marks) >= MAX_IN_FLIGHT_PER_OPENING:
            self.stats["in_flight_capped"] = self.stats.get("in_flight_capped", 0) + 1
            return False
        ttl = float(REQUEST_TTL_S) if blocking is True else MARK_TTL_S
        self._in_flight.setdefault(key, []).append([now, None, sender, role, ttl])
        return True

    def release_in_flight(self, name: str, owner: str, now: float) -> None:
        """The call returned no request id (refused, failed): drop its mark, the
        oldest unclaimed one of this opening."""
        e = self._entries.get(name)
        if e is None or e.owner != owner:
            return
        marks = self._live_marks((name, owner, e.opened), now)
        for m in marks:
            if m[1] is None:
                marks.remove(m)
                return

    def claim_notice(
        self, request_id: Any, name: str, now: float, *, sender: Any = None, role: Any = None
    ) -> Optional[str]:
        """Like ``notice_owner``, but an outcome whose request is NOT bound yet may
        consume one unclaimed in-flight mark of this exact opening that was made for
        the same notice ``sender`` and requested ``role``, and is then bound (an
        outcome that beat its own tool call home: an immediate auto-approval or a
        blocking wait). Mutates; the adapter calls it from its loop only."""
        owner = self.notice_owner(request_id, name, now)
        if owner is not None:
            return owner
        if not isinstance(request_id, str) or not _REQUEST_ID_RE.fullmatch(request_id):
            return None
        if request_id in self._requests:
            return None  # bound elsewhere: never re-homed by a mark
        e = self._entries.get(name)
        if e is None or self._idle(e, now):
            return None
        key = (name, e.owner, e.opened)
        if not isinstance(sender, str) or not isinstance(role, str):
            return None
        for m in self._live_marks(key, now):
            if m[1] is None and m[2] == sender and m[3] == role:
                m[1] = request_id
                self._requests[request_id] = (name, e.owner, e.opened, now)
                self._prune_requests(now)
                self._save()
                self.stats["notice_claimed_in_flight"] = self.stats.get("notice_claimed_in_flight", 0) + 1
                return e.owner
        return None

    def touch(self, name: str, owner: str, now: float) -> bool:
        """Outbound traffic in ``name`` toward its owner keeps it alive."""
        e = self._entries.get(name)
        if e is None or e.owner != owner or self._idle(e, now):
            return False
        e.last_seen = max(e.last_seen, now)
        self._save()
        return True

    def expire(self, now: float) -> List[str]:
        gone = [n for n, e in self._entries.items() if self._idle(e, now)]
        for n in gone:
            del self._entries[n]
        if gone:
            self.stats["expired"] += len(gone)
            self._save()
        return gone

    # ----- persistence -----

    def load(self, now: float) -> List[str]:
        """Restore the registry; returns warnings. Every row is re-validated and the
        caps are re-applied (oldest opened kept first), so a hand-edited or stale
        file can neither smuggle in a bad name nor exceed a cap."""
        if self._path is None:
            return []
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return []
        except (OSError, ValueError) as exc:
            return [f"nats: {self._path.name} unreadable ({type(exc).__name__}); starting empty"]
        rows = raw.get("sessions") if isinstance(raw, dict) else None
        if not isinstance(rows, list):
            return [f"nats: {self._path.name} has no sessions list; starting empty"]
        dropped = 0
        per_peer: Dict[str, int] = {}
        for row in sorted((r for r in rows if isinstance(r, dict)), key=lambda r: _num(r.get("opened"))):
            name, owner = row.get("name"), row.get("owner")
            opened, seen = _num(row.get("opened")), _num(row.get("last_seen"))
            ok = (
                _finite(row.get("opened"))
                and _finite(row.get("last_seen"))
                and valid_name(name)
                and isinstance(owner, str)
                and _AGENT_RE.fullmatch(owner) is not None
                and opened > 0
                and name not in self._entries
                and len(self._entries) < self.cfg.max_sessions
                and per_peer.get(owner, 0) < self.cfg.max_per_peer
            )
            if not ok:
                dropped += 1
                continue
            # A clock that went backwards must not keep a name alive forever.
            seen = min(max(seen, opened), now)
            entry = _Entry(owner=owner, opened=min(opened, now), last_seen=seen)
            if self._idle(entry, now):
                dropped += 1
                continue
            self._entries[name] = entry
            per_peer[owner] = per_peer.get(owner, 0) + 1
        dropped += len(rows) - sum(1 for r in rows if isinstance(r, dict))
        stored = raw.get("requests")
        for row in stored if isinstance(stored, list) else []:
            if not isinstance(row, dict):
                continue
            rid, name, owner = row.get("request_id"), row.get("name"), row.get("owner")
            opened, at = row.get("opened"), row.get("bound_at")
            if (
                isinstance(rid, str)
                and _REQUEST_ID_RE.fullmatch(rid)
                and valid_name(name)
                and isinstance(owner, str)
                and _AGENT_RE.fullmatch(owner)
                and _finite(opened)
                and _finite(at)
            ):
                self._requests[rid] = (name, owner, float(opened), min(float(at), now))
        self._prune_requests(now)
        return [f"nats: {dropped} stored conversation session(s) dropped on load"] if dropped else []

    def _save(self) -> None:
        if self._path is None:
            return
        rows = [
            {"name": n, "owner": e.owner, "opened": e.opened, "last_seen": e.last_seen}
            for n, e in self._entries.items()
        ]
        requests = [
            {"request_id": r, "name": n, "owner": o, "opened": op, "bound_at": at}
            for r, (n, o, op, at) in self._requests.items()
        ]
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._path.with_name(self._path.name + ".tmp")
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"v": 1, "sessions": rows, "requests": requests}, fh, allow_nan=False)
            os.replace(tmp, self._path)
        except (OSError, ValueError):
            # Persistence is a convenience (the advertisement survives a restart);
            # a write failure must never break delivery.
            pass

    # ----- internals -----

    def _idle(self, e: _Entry, now: float) -> bool:
        return now - e.last_seen >= self.cfg.idle_ttl_s

    def _refuse(self, reason: str) -> Tuple[str, str]:
        self.stats["refused"] += 1
        return "refused", reason

    def _prune_requests(self, now: float) -> None:
        for rid in [r for r, b in self._requests.items() if not 0 <= now - b[3] < REQUEST_TTL_S]:
            del self._requests[rid]
        while len(self._requests) > MAX_REQUEST_BINDINGS:
            self._requests.popitem(last=False)

    def _remember_opens(self, peer: str, window: List[float]) -> None:
        self._opens[peer] = window
        while len(self._opens) > MAX_RATE_PEERS:
            self._opens.popitem(last=False)


def admit_frame(
    reg: Registry,
    *,
    name: str,
    peer: str,
    topic: str,
    body: Dict[str, Any],
    now: float,
    authorized: bool = True,
) -> Tuple[str, str, str]:
    """Decide one inbound conversation frame (after the sender check, rule 0 and
    the loop breaker).

    Returns ``("deliver", owner, how)`` with ``how`` in open | resume | nack |
    notice, ``("main", "", reason)`` (deliver as if addressed to main: today's
    path), ``("drop", "", reason)`` (silently, never NACKed) or
    ``("refuse", "", reason)`` (the caller NACKs it like an unknown session).
    """
    if peer in reg.cfg.notice_senders:
        if topic == NOTICE_TOPIC and body.get("kind") == NOTICE_KIND:
            owner = reg.claim_notice(body.get("request_id"), name, now, sender=peer, role=body.get("requested_role"))
            return ("deliver", owner, "notice") if owner is not None else ("main", "", "notice_to_main")
        return "refuse", "", reg._refuse("service_sender")[1]
    owner = reg.owner_of(name, now)
    if "session_error" in body:
        return ("deliver", peer, "nack") if owner == peer else ("drop", "", "nack_no_session")
    if not authorized:
        return "refuse", "", reg._refuse("unauthorized")[1]
    verdict, reason = reg.admit(name, peer, now)
    if verdict == "refused":
        return "refuse", "", reason
    return "deliver", peer, verdict


def _finite(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def _num(v: Any) -> float:
    return float(v) if _finite(v) else 0.0
