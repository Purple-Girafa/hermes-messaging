"""Read-only fleet peer view.

Why this exists
---------------
Every agent on the bus publishes liveness to ``agents.<name>.heartbeat`` every
60 s, and both plugins deliberately *filter those out* so they never reach the
model. The consequence is that nobody can answer "who is alive, and what do we
actually know about them" without hand-subscribing. This module keeps the
received heartbeats (the TS plugin's filter comment at ``server.ts:205`` says
exactly that: they are received "so future tools like nats_peer_status can
aggregate them") and joins them with two things an operator needs next to
liveness:

  * the xkv1 **key directory** — does this peer have a public key, under which
    ``kid``, and is it still inside its validity window;
  * our own **e2e peer config** — ``write`` / ``require_from``, so the canary
    (P3) can see what flipping a flag would do before flipping it.

Deliberate limits
-----------------
Read-only. It does not subscribe, does not mutate the directory and does not
send: the adapter owns the one ``agents.*.heartbeat`` subscription and hands the
frames to :class:`PeerStore`. It never renders key material — ``kid`` and the
validity dates are metadata, ``xkey_pub`` bytes are not — and nothing from a
heartbeat body is echoed except scalars sanitised to a character whitelist plus a
subscription *count*.

Three invariants the tests pin:

1. **Age is measured on our arrival clock, never on the published ``ts``.** A
   peer with clock skew would otherwise read fresh forever, and this lane's
   standing contract is that a peer's self-reported field is telemetry, never a
   decision input.
2. **Absence is reported, not guessed.** ``hermes-messaging`` publishes no
   version/hostname (``the TypeScript plugin`` does), so the Python peer's
   row simply carries no ``v``/``host`` column while the TS peer's does. Printing
   a placeholder would be inventing a value and make the fleet look uniform when
   the wire says it is not.
3. **The body's ``from`` never renames a peer.** Entries are keyed by the
   authorised subject (``agents.<name>.heartbeat``); a body claiming a different
   identity is appended as ``CLAIMED-from=...`` telemetry and nothing more, the
   same rule applies to the encryption stamp.  The same rule in reverse sets
   the scope: the subject must *be* ``agents.<token>.heartbeat`` with a token the
   adapter itself would accept, or the frame is not attributable and is dropped.
   A body-named row (the earlier service path) hands any publisher on any subject
   the power to mint peer names and, through ``max_entries``, push the real ones
   out.
"""

from __future__ import annotations

import json
import re
import time
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

DEFAULT_TTL_S = 600
DEFAULT_STALE_AFTER_S = 180
DEFAULT_MAX_ENTRIES = 64
DEFAULT_MAX_SUBSCRIPTIONS = 6
MAX_LABEL_CHARS = 120

#: Peer-visible fields are printed inside a fixed-width column, so they come
#: through a whitelist rather than an escape routine: an untrusted publisher can
#: put anything in ``hostname``/``version``, including control codes and
#: newlines that would forge extra rows in the rendered view.
_LABEL_OK = re.compile(r"[^A-Za-z0-9 .:+/@_\-]")

#: ``schemas/nats/heartbeat.v1.json`` keeps ``ts`` permissive on purpose.
_DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")

#: The one subject this module will attribute a heartbeat to. Deliberately an
#: exact match, not a suffix test: `bridge.heartbeat` and
#: `agents.<x>.<extra>.heartbeat` are not agent liveness, and the tail token of a
#: subject is attacker-chosen text the moment the match is loose.
HEARTBEAT_SUBJECT = "agents.*.heartbeat"

#: Same rule ``adapter._PEER_TOKEN_RE`` uses to authorise a peer on a DM subject:
#: one label, no dots (a dot would let `agents.a.heartbeat.b` style text or a
#: second label masquerade as a peer). Imported when the adapter is importable so
#: the two views cannot drift; the fallback is pinned equal by a test either way.
try:  # pragma: no cover - import shape depends on the layout under test
    from adapter import _PEER_TOKEN_RE as _PEER_TOKEN_RE
except Exception:  # pragma: no cover - standalone /tmp/verify copy
    _PEER_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")

_HEARTBEAT_SUBJECT_RE = re.compile(r"^agents\.(" + _PEER_TOKEN_RE.pattern.lstrip("^").rstrip("$") + r")\.heartbeat$")

MAX_TS_CHARS = 40


def sanitize_label(value: Any, limit: int = MAX_LABEL_CHARS) -> str:
    """Whitelist-clean a peer-supplied scalar for display. Non-strings → ``''``."""
    if not isinstance(value, str):
        return ""
    cleaned = _LABEL_OK.sub("", value).strip()
    return cleaned[:limit]


def _bounded_ts(value: Any) -> Any:
    """Keep the published timestamp as diagnostics, bounded in bytes.

    Numbers are inherently bounded; a string is whatever the publisher typed, so
    it is sliced to `MAX_TS_CHARS`. Nothing in the view reads this value to decide
    liveness — that is the adapter's arrival clock — so a truncated stamp costs a
    diagnostic, never a decision.
    """
    if isinstance(value, str):
        return value[:MAX_TS_CHARS]
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value
    return None


def parse_heartbeat(subject: str, raw: Any, *, claimed_only: bool = False) -> dict | None:
    """Normalise one agent heartbeat, or return None if it is not attributable.

    ``subject`` decides identity, and only in one shape: ``agents.<token>.heartbeat``
    with ``<token>`` matching the adapter's own peer-token rule. NATS authorised
    the publisher by that subject, so a body claiming to be someone else is
    recorded as ``claimed_from`` for divergence reporting and never used as the
    key — and a subject we cannot read a token out of gives us no row at all.
    """
    if not isinstance(subject, str):
        return None
    match = _HEARTBEAT_SUBJECT_RE.match(subject)
    if match is None:
        return None
    peer = match.group(1)

    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = raw.decode()
        except Exception:
            return None
    if isinstance(raw, str):
        try:
            payload = json.loads(raw)
        except Exception:
            return None
    else:
        payload = raw
    if not isinstance(payload, Mapping):
        return None

    subscriptions = payload.get("subscriptions")
    subs_count = len(subscriptions) if isinstance(subscriptions, list) else None
    return {
        "peer": peer,
        "version": sanitize_label(payload.get("version")) or None,
        "hostname": sanitize_label(payload.get("hostname")) or None,
        "uptime_s": payload.get("uptime_s") if isinstance(payload.get("uptime_s"), (int, float)) else None,
        "interval_ms": payload.get("interval_ms") if isinstance(payload.get("interval_ms"), (int, float)) else None,
        "subscriptions_count": subs_count,
        "auth": sanitize_label(payload.get("auth"), 32) or None,
        "claimed_from": sanitize_label(payload.get("from") or payload.get("agent_name"), 64) or None,
        # Diagnostics only. Capped: a 400 MB `ts` is not a timestamp, and the
        # field must not become the one unbounded value in a per-peer record.
        "published_ts": _bounded_ts(payload.get("ts")),
    }


class PeerStore:
    """Bounded ``peer -> last heartbeat`` map keyed on our arrival clock.

    One entry per peer (replaced on each tick), so a week of 60 s heartbeats
    costs one record per peer. ``max_entries`` evicts the least-recently-seen
    peer; expired peers are dropped on read.
    """

    def __init__(
        self,
        *,
        ttl_s: int = DEFAULT_TTL_S,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        now_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        if ttl_s <= 0 or max_entries <= 0:
            raise ValueError("ttl_s and max_entries must be positive")
        self.ttl_s = ttl_s
        self.max_entries = max_entries
        self._now_fn = now_fn
        self._entries: OrderedDict[str, dict] = OrderedDict()

    def record(self, subject: str, raw: Any, *, now: float | None = None, self_user: str | None = None) -> bool:
        """Store one frame. Returns False when it was not a usable heartbeat."""
        rec = parse_heartbeat(subject, raw)
        if rec is None:
            return False
        if self_user is not None and rec["peer"] == self_user:
            return False  # our own echo is not evidence about a peer
        stamp = self._now_fn() if now is None else float(now)
        existing = self._entries.get(rec["peer"])
        rec["first_seen"] = existing["first_seen"] if existing else stamp
        rec["last_seen"] = stamp
        rec["beats"] = (existing["beats"] if existing else 0) + 1
        if existing is not None:
            self._entries.move_to_end(rec["peer"])
        self._entries[rec["peer"]] = rec
        while len(self._entries) > self.max_entries:
            self._evict_one()
        return True

    def record_heartbeat(
        self, subject: str, raw: Any, *, now: float | None = None, self_user: str | None = None
    ) -> bool:
        """Adapter-facing entry point: record only agent heartbeat subjects.

        The subject test lives here (not in the adapter) so it is covered by
        these tests: a frame on any other subject must never enter the liveness
        store, no matter how plausible its body looks. ``parse_heartbeat`` applies
        the same exact-subject rule, so the two cannot disagree about scope.
        """
        if not isinstance(subject, str) or not subject.endswith(".heartbeat"):
            # Cheap pre-filter for the common non-heartbeat case; parse is the
            # authority on scope, this only avoids a JSON decode on every DM frame.
            return False
        return self.record(subject, raw, now=now, self_user=self_user)

    def _evict_one(self) -> None:
        oldest = min(self._entries.items(), key=lambda kv: kv[1]["last_seen"])[0]
        self._entries.pop(oldest, None)

    def snapshot(self, *, now: float | None = None, stale_after_s: int = DEFAULT_STALE_AFTER_S) -> dict[str, dict]:
        """Live peers (expired entries dropped), annotated with age and staleness."""
        stamp = self._now_fn() if now is None else float(now)
        out: dict[str, dict] = {}
        for peer, rec in list(self._entries.items()):
            age = stamp - rec["last_seen"]
            if age > self.ttl_s:
                self._entries.pop(peer, None)
                continue
            view = dict(rec)
            view["age_s"] = round(age, 1)
            view["stale"] = age > stale_after_s
            out[peer] = view
        return out

    def clear(self) -> None:
        """Call on disconnect: entries we cannot refresh are not evidence."""

        self._entries.clear()

    def __len__(self) -> int:
        return len(self._entries)


def _date_state(not_after: Any, today: str) -> str:
    """Same string-compare rule :class:`e2e.KeyDirectory` uses for validity."""
    if not isinstance(not_after, str) or not _DATE_PATTERN.match(not_after):
        return "unknown"
    return "expired" if today > not_after else "valid"


def _latest_entry(entries: Iterable[Any]) -> Mapping[str, Any] | None:
    best: Mapping[str, Any] | None = None
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        if best is None or str(entry.get("not_after") or "") >= str(best.get("not_after") or ""):
            best = entry
    return best


def _directory_view(directory: Any) -> dict[str, list[Mapping[str, Any]]]:
    """Read the directory as ``agent -> entries`` without ever touching key bytes."""
    if directory is None:
        return {}
    summary = getattr(directory, "summary", None)
    raw = summary() if callable(summary) else directory
    if not isinstance(raw, Mapping):
        return {}
    if "agents" in raw and isinstance(raw["agents"], Mapping):
        raw = raw["agents"]
    out: dict[str, list[Mapping[str, Any]]] = {}
    for agent, entries in raw.items():
        if not isinstance(agent, str) or not isinstance(entries, list):
            continue
        out[agent] = [e for e in entries if isinstance(e, Mapping)]
    return out


def _peers_config(config: Any) -> dict[str, Mapping[str, Any]]:
    if isinstance(config, Mapping):
        peers = config.get("peers", {})
    else:
        peers = getattr(config, "peers", {}) or {}
    return (
        {k: v for k, v in peers.items() if isinstance(k, str) and isinstance(v, Mapping)}
        if isinstance(peers, Mapping)
        else {}
    )


def _flags(peer_cfg: Mapping[str, Any] | None) -> str:
    if not peer_cfg:
        return "write=false require_from=false"
    write = bool(peer_cfg.get("write", False))
    require = bool(peer_cfg.get("require_from", False))
    return f"write={'true' if write else 'false'} require_from={'true' if require else 'false'}"


def build_peers_view(
    store: PeerStore | None,
    directory: Any = None,
    config: Any = None,
    *,
    now: float | None = None,
    now_date: str | None = None,
    stale_after_s: int = DEFAULT_STALE_AFTER_S,
    e2e_enabled: bool | None = None,
    enforcing: bool | None = None,
    directory_wired: bool = False,
) -> str:
    """Render the join of live heartbeats, key directory and e2e peer config.

    ``directory`` accepts a :class:`e2e.KeyDirectory`, its ``summary()`` output,
    or a raw ``{agent: [entry]}`` mapping. Order is deterministic: fresh peers by
    rising age, then stale peers, then directory entries we have never heard
    from (the ones a canary is most likely to be blocked on).
    """
    today = now_date or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    live = store.snapshot(now=now, stale_after_s=stale_after_s) if store is not None else {}
    dir_entries = _directory_view(directory)
    # KeyDirectory keeps an agent's key with an EMPTY list when every entry was
    # dropped as malformed at load. Listing such an agent under
    # "directory-only (key on file)" would be a false fact of exactly the kind a
    # canary acts on, so an agent with no usable entry is not a known key.
    dir_entries = {
        agent: entries
        for agent, entries in dir_entries.items()
        if any(isinstance(e, Mapping) and e.get("kid") for e in (entries or []))
    }
    peer_cfg = _peers_config(config)

    if e2e_enabled is None and isinstance(config, Mapping):
        e2e_enabled = bool(config.get("e2e_enabled", False))
    if enforcing is None and isinstance(config, Mapping):
        enforcing = bool(config.get("e2e_enforcing", False))

    lines: list[str] = []
    lines.append(
        "nats_peers — read-only fleet view (heartbeats + xkv1 directory + e2e config). Never exposes key material."
    )
    lines.append(
        f"e2e: enabled={'true' if e2e_enabled else 'false'} "
        f"enforcing={'true' if enforcing else 'false'} | "
        f"peers seen (<= {getattr(store, 'ttl_s', DEFAULT_TTL_S)}s): {len(live)} | "
        f"directory agents: {len(dir_entries)}"
    )

    def key_note(peer: str) -> str:
        if not dir_entries and not directory_wired:
            # No KeyDirectory is wired into the adapter (e2e off). Saying
            # `no-key` here would assert a directory fact we do not hold, and an
            # operator would go hunting for a minting gap that does not exist.
            return "key=directory-not-wired"
        entries = dir_entries.get(peer)
        if not entries:
            return "key=no-key"
        latest = _latest_entry(entries)
        if latest is None:
            return f"key={len(entries)} malformed"
        kid = sanitize_label(latest.get("kid"), 40)
        state = _date_state(latest.get("not_after"), today)
        # `not_after` is directory data, not ours. It is printed only in the exact
        # YYYY-MM-DD shape _date_state itself accepted; anything else degrades to
        # the bare state word instead of pasting unknown text into the line.
        not_after = latest.get("not_after")
        show_date = isinstance(not_after, str) and _DATE_PATTERN.match(not_after)
        extra = "" if state == "valid" else (f" ({not_after})" if show_date else "")
        return f"kid={kid or 'unknown'} key={state}{extra}"

    def render(peer: str, rec: Mapping[str, Any] | None) -> str:
        if rec is None:
            head = f"  {peer:<22} last=never-seen"
        else:
            head = f"  {peer:<22} last={int(rec['age_s'])}s{'' if rec['stale'] else ''}"
            if rec.get("version"):
                head += f" v{rec['version']}"
            if rec.get("hostname"):
                head += f" host={rec['hostname']}"
            if rec.get("auth"):
                head += f" auth={rec['auth']}"
        head += f" {key_note(peer)} {_flags(peer_cfg.get(peer))}"
        if rec is not None and rec.get("subscriptions_count") is not None:
            head += f" subs={rec['subscriptions_count']}"
        if rec is not None and rec.get("claimed_from") and rec["claimed_from"] != peer:
            # Telemetry only: a body claiming a different identity than the
            # authorised subject is worth a line, never a rename.
            head += f" CLAIMED-from={rec['claimed_from']}"
        return head

    fresh = sorted((p for p, r in live.items() if not r["stale"]), key=lambda p: live[p]["age_s"])
    stale = sorted((p for p, r in live.items() if r["stale"]), key=lambda p: live[p]["age_s"])
    silent = sorted(p for p in dir_entries if p not in live)
    # Configured-but-silent: a peer whose flags we hold but for which we have no
    # heartbeat AND no directory entry. It must appear (a canary blocked on
    # `no_recipient_key` needs to see the flags next to the absence) but it must
    # NOT claim a key state — we simply have no directory information at all.
    config_only = sorted(p for p in peer_cfg if p not in live and p not in dir_entries)

    if fresh:
        lines.append("alive:")
        lines.extend(render(p, live[p]) for p in fresh)
    if stale:
        lines.append(f"stale (> {stale_after_s}s, within {getattr(store, 'ttl_s', DEFAULT_TTL_S)}s TTL):")
        lines.extend(f"{render(p, live[p])} STALE" for p in stale)
    if silent:
        lines.append("directory-only (key on file, never heard from):")
        lines.extend(render(p, None) for p in silent)
    if config_only:
        lines.append("configured-only (no heartbeat, no directory entry):")
        for peer in config_only:
            lines.append(f"  {peer:<22} last=never-seen key=unknown {_flags(peer_cfg.get(peer))}")
    if not (fresh or stale or silent or config_only):
        lines.append("  (no peers seen, no directory entries, no configured peers)")
    return "\n".join(lines)
