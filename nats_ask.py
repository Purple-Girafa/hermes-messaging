"""In-session ask/reply bookkeeping.

Pure logic, no I/O: the adapter owns publishing, redaction and sealing; this module
only tracks which asks are waiting and decides whether an inbound DM answers one.

Trust rules enforced here (the adapter passes what it authenticated):

* ``peer`` is the ACL-authentic subject token, never a body ``from``.
* An ask is only answered by a DM from the peer it was sent to. A reply from anyone
  else that quotes the same ``in_reply_to`` is ignored (and stays an ordinary DM).
* For a ``require_from`` peer only a body that an envelope opened and verified counts.
* Ids must match the schema pattern; anything else is treated as absent.
"""

from __future__ import annotations

import re
import secrets
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional

# envelope.v1.json: msg_id / in_reply_to / ask_id.
WIRE_ID_RE = re.compile(r"[A-Za-z0-9_-]{8,64}")
STATUSES = ("working", "blocked", "done", "failed")
FINAL_STATUSES = ("done", "failed")

DEFAULT_TIMEOUT_S = 300
MAX_TIMEOUT_S = 1800
MAX_PENDING_ASKS = 16
MAX_STATUSES_PER_ASK = 8
STATUS_TEXT_LIMIT = 2000
REPLY_TEXT_LIMIT = 8000


class AskLimitError(RuntimeError):
    """Too many asks are already waiting."""


def new_wire_id(prefix: str = "msg") -> str:
    """``<prefix>-<32 hex>``: 128 random bits, 36 chars, inside the schema pattern."""
    return f"{prefix}-{secrets.token_hex(16)}"


def valid_wire_id(value: Any) -> bool:
    return isinstance(value, str) and WIRE_ID_RE.fullmatch(value) is not None


def clean_wire_id(value: Any) -> str:
    return value if valid_wire_id(value) else ""


def clamp_timeout(value: Any) -> int:
    """Seconds in 1..1800; garbage falls back to the 300 s default."""
    try:
        seconds = int(float(value))
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_TIMEOUT_S
    return max(1, min(seconds, MAX_TIMEOUT_S))


def _cap(value: Any, limit: int) -> str:
    text = value if isinstance(value, str) else ""
    return text[:limit]


@dataclass
class PendingAsk:
    peer: str
    msg_id: str
    ask_id: str
    future: Any  # asyncio.Future owned by the adapter loop
    statuses: Deque[Dict[str, str]] = field(default_factory=lambda: deque(maxlen=MAX_STATUSES_PER_ASK))

    def latest_status(self) -> Optional[Dict[str, str]]:
        return dict(self.statuses[-1]) if self.statuses else None


class AskRegistry:
    """Waiting asks, capped; resolved by :meth:`handle` from the inbound DM path."""

    def __init__(self, max_pending: int = MAX_PENDING_ASKS) -> None:
        self.max_pending = max_pending
        self._pending: Dict[str, PendingAsk] = {}

    def __len__(self) -> int:
        return len(self._pending)

    def register(self, peer: str, msg_id: str, ask_id: str, future: Any) -> PendingAsk:
        if len(self._pending) >= self.max_pending:
            raise AskLimitError(f"{self.max_pending} asks are already waiting; wait for one to finish")
        entry = PendingAsk(peer=peer, msg_id=msg_id, ask_id=ask_id, future=future)
        self._pending[ask_id] = entry
        return entry

    def release(self, ask_id: str) -> None:
        self._pending.pop(ask_id, None)

    def handle(self, peer: str, data: Dict[str, Any], *, verified: bool, require_verified: bool) -> bool:
        """True when ``data`` (from ``peer``) belonged to a waiting ask and was consumed.

        Consumed means: not delivered to the model as a DM, because the ``nats_ask``
        tool call returns it. A message that matches nothing returns False and takes
        the normal DM path (late replies after a timeout therefore still arrive).
        """
        in_reply_to = clean_wire_id(data.get("in_reply_to"))
        ask_id = clean_wire_id(data.get("ask_id"))
        if not in_reply_to and not ask_id:
            return False
        if require_verified and not verified:
            return False
        for entry in list(self._pending.values()):
            if entry.peer != peer:
                continue
            if not ((in_reply_to and in_reply_to == entry.msg_id) or (ask_id and ask_id == entry.ask_id)):
                continue
            fut = entry.future
            if fut is not None and fut.done():
                return False  # already resolved: this frame is an ordinary DM
            status = data.get("status")
            status = status if status in STATUSES else None
            if status in ("working", "blocked"):
                record = {"status": status}
                text = _cap(data.get("text"), STATUS_TEXT_LIMIT)
                if text:
                    record["text"] = text
                entry.statuses.append(record)
                return True
            # Remove at resolution, atomically with set_result: the waiter wakes later,
            # and a frame that lands in between must take the normal DM path.
            self._pending.pop(entry.ask_id, None)
            if fut is not None:
                fut.set_result(
                    {
                        "from": peer,
                        "text": _cap(data.get("text"), REPLY_TEXT_LIMIT),
                        "status": status,
                        "ask_id": entry.ask_id,
                        "in_reply_to": entry.msg_id,
                        "reply_msg_id": clean_wire_id(data.get("msg_id")),
                        "verified": bool(verified),
                    }
                )
            return True
        return False

    def statuses(self, ask_id: str) -> List[Dict[str, str]]:
        entry = self._pending.get(ask_id)
        return [dict(s) for s in entry.statuses] if entry else []
