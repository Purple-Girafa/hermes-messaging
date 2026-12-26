"""Turn state for honest delivery receipts.

A DM injected into a busy Hermes session is read only at that session's NEXT
turn: in one case that was 32 minutes behind a 1210 s turn, while the sender saw a
bare ``delivery: injected``. This module tracks running agent turns through
core's supported plugin hooks and phrases a ``delivery_reason`` for the receipt.

* ``pre_llm_call``  fires once at turn START (agent/turn_context.py) with
  ``session_id``, ``turn_id``, ``platform``, ``parent_session_id``.
* ``post_llm_call`` fires at a normal turn END (agent/turn_finalizer.py).
* ``on_session_end`` fires when a run ends, including an interrupted one
  (the raft platform plugin uses the same pair for start/stop).

Turns are keyed by ``turn_id``: context compression can change an agent's
``session_id`` in the middle of a turn, and an end hook carrying the new id
must still clear the turn. Subagent turns (``parent_session_id`` set) are not
tracked: they do not block the main session's input.

End hooks fire only from core's finalize path; a turn that exits early (an
API error after retries, an interrupt during backoff, an escaping exception)
fires neither. Two defences: a new turn START for the same ``session_id``
drops that session's earlier entries (a session runs one top-level turn at a
time, so a new start proves the old one ended), and entries age out after
``max_age_s`` (1h; the longest observed turn was 1210 s) as UNKNOWN.

What this can and cannot say, pinned by tests/test_turn_state.py:

* The hooks carry no gateway ``session_key``, so a running turn is not tied to
  the exact session a live DM lands in: the live reason says a turn is running
  "on this gateway" and that IF it is the target session the DM waits for it.
  (Session-mode delivery checks the exact session in the adapter instead.)
* "session idle" means no hooked turn was running at that moment. It is a
  best effort, not a guarantee: a burst of DMs to an idle session, or a turn
  in an out-of-process worker that fires no hooks here, can still queue.
* Hooks that are not known to this core mean "turn state unknown", never
  "idle"; so does an aged-out entry.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple

logger = logging.getLogger(__name__)

REASON_UNKNOWN = "turn state unknown"
REASON_IDLE = "session idle"

_START_HOOK = "pre_llm_call"
_END_HOOKS = ("post_llm_call", "on_session_end")


def _scalar(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


class TurnTracker:
    """Running top-level agent turns on this gateway, from core hook events."""

    def __init__(self, clock: Callable[[], float] = time.monotonic, max_age_s: float = 3600.0) -> None:
        self._clock = clock
        self._max_age_s = max_age_s
        self._lock = threading.Lock()
        # turn_id -> (session_id, started_at)
        self._turns: Dict[str, Tuple[str, float]] = {}
        self.available = False

    def on_turn_start(self, **kwargs: Any) -> None:
        if _scalar(kwargs.get("parent_session_id")):
            return  # a subagent turn does not block the main session
        turn_id = _scalar(kwargs.get("turn_id"))
        if not turn_id:
            return
        session_id = _scalar(kwargs.get("session_id"))
        with self._lock:
            if session_id:  # a new start proves this session's earlier turn ended
                for tid in [t for t, (sid, _) in self._turns.items() if sid == session_id and t != turn_id]:
                    del self._turns[tid]
            self._turns.setdefault(turn_id, (session_id, self._clock()))
        return None  # a pre_llm_call return value would be injected into the prompt

    def on_turn_end(self, **kwargs: Any) -> None:
        turn_id = _scalar(kwargs.get("turn_id"))
        session_id = _scalar(kwargs.get("session_id"))
        with self._lock:
            if turn_id and turn_id in self._turns:
                del self._turns[turn_id]
                return
            if session_id:  # an end hook without a matching turn id (older core)
                for tid in [t for t, (sid, _) in self._turns.items() if sid == session_id]:
                    del self._turns[tid]

    def running_for_s(self) -> Optional[float]:
        """Age of the oldest live running turn; None when there is none."""
        now = self._clock()
        with self._lock:
            ages = [now - started for _, started in self._turns.values() if now - started <= self._max_age_s]
        return max(ages) if ages else None

    def has_stale(self) -> bool:
        now = self._clock()
        with self._lock:
            return any(now - started > self._max_age_s for _, started in self._turns.values())

    def describe(self) -> str:
        """The receipt's delivery_reason for a DM injected right now."""
        if not self.available:
            return REASON_UNKNOWN
        age = self.running_for_s()
        if age is not None:
            return (
                f"a turn is running on this gateway ({age:.0f}s); "
                "if it is the target session, the DM is read when that turn ends"
            )
        if self.has_stale():
            return REASON_UNKNOWN
        return REASON_IDLE


TRACKER = TurnTracker()


def _core_knows_hooks() -> bool:
    """Core stores unknown hook names with only a warning, so a successful
    register_hook proves nothing: check core's own list when it is importable."""
    try:
        from hermes_cli.plugins import VALID_HOOKS
    except Exception:
        return True  # cannot tell (tests, a stripped core); registration decides
    return all(name in VALID_HOOKS for name in (_START_HOOK, *_END_HOOKS))


def register_hooks(ctx: Any, tracker: TurnTracker = TRACKER) -> bool:
    """Register the turn hooks on ``ctx``. True when all registered; on any
    failure the tracker stays unavailable, so receipts say "unknown", not "idle"."""
    if not _core_knows_hooks():
        logger.warning("[nats] core lacks turn hooks; receipts report %r", REASON_UNKNOWN)
        tracker.available = False
        return False
    try:
        ctx.register_hook(_START_HOOK, tracker.on_turn_start)
        for name in _END_HOOKS:
            ctx.register_hook(name, tracker.on_turn_end)
    except Exception as exc:  # an older core without these hooks
        logger.warning("[nats] turn-state hooks unavailable (%s); receipts report %r", exc, REASON_UNKNOWN)
        tracker.available = False
        return False
    tracker.available = True
    return True
