"""Inbound secret-shape counting and the
optional per-peer outbound DM rate limit.

Pure module (no adapter, no NATS), mirrored by the TypeScript plugin
``inbound-guard.ts`` with the same counter and config names.

Inbound: COUNT only. The detector is the outbound redactor's own rule set
(``OutboundRedactor.redact``), so there is no second pattern list to drift.
The redaction output is discarded: the message is never rewritten, the matched
value or any part of it is never logged or returned, and nothing is added to
meta. A scan failure is swallowed and counts nothing (the counter is
telemetry; delivery must never depend on it).

Rate limit: ``outbound_rate_limit: {per_peer_per_min: N}``. Absent, or anything
other than a positive integer, means OFF: no limiter object is built, so the
send path is byte-identical to a build without this module.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from typing import Any, Deque, Optional, Tuple

#: The redactor's own regex-time bound (adapter ``_REDACT_MAX_CHARS``). Inbound
#: text is scanned up to this many characters, so the count is a lower bound.
SCAN_MAX_CHARS = 16_384
WINDOW_S = 60.0
#: Distinct peers tracked at once; beyond this the least recently used go.
MAX_PEERS = 1024


def note_inbound_secret_shape(redactor: Any, text: Any) -> bool:
    """True if ``text`` is secret-shaped by the redactor's rules. Never raises, never logs."""
    if redactor is None or not isinstance(text, str) or not text:
        return False
    try:
        _masked, items = redactor.redact(text[:SCAN_MAX_CHARS])
        return bool(items and items > 0)
    except Exception:
        # unavailable / diverged / unscannable: count nothing, deliver anyway
        return False


def parse_outbound_rate_limit(raw: Any) -> Optional[int]:
    """The per-peer-per-minute cap, or None (feature off) unless a positive integer."""
    if not isinstance(raw, dict):
        return None
    n = raw.get("per_peer_per_min")
    if isinstance(n, bool) or not isinstance(n, int) or n < 1:
        return None
    return n


class OutboundRateLimiter:
    """Sliding 60 s window per recipient identity."""

    def __init__(self, per_peer_per_min: int) -> None:
        self.per_peer_per_min = per_peer_per_min
        self._sent: "OrderedDict[str, Deque[float]]" = OrderedDict()

    def try_consume(self, peer: str, now: float) -> Optional[int]:
        """Take one slot for ``peer``: None when allowed, else seconds until one frees up."""
        window = self._sent.pop(peer, None) or deque()
        while window and now - window[0] >= WINDOW_S:
            window.popleft()
        if len(window) >= self.per_peer_per_min:
            self._sent[peer] = window
            return max(1, int(-(-(window[0] + WINDOW_S - now) // 1)))
        window.append(now)
        self._sent[peer] = window  # re-inserted last: LRU order
        while len(self._sent) > MAX_PEERS:
            self._sent.popitem(last=False)
        return None


def make_outbound_rate_limiter(raw: Any) -> Optional[OutboundRateLimiter]:
    """None (the default) = off."""
    n = parse_outbound_rate_limit(raw)
    return OutboundRateLimiter(n) if n is not None else None


def rate_limit_refusal(peer: str, limit: int, retry_after_s: int) -> str:
    """The tool error for a refused send. Names the peer and the limit, nothing else."""
    return (
        f"outbound rate limit exceeded (outbound_rate_limited): {limit} DM(s) per minute to {peer}; "
        f"nothing was sent, retry in ~{retry_after_s}s"
    )


__all__: Tuple[str, ...] = (
    "SCAN_MAX_CHARS",
    "OutboundRateLimiter",
    "make_outbound_rate_limiter",
    "note_inbound_secret_shape",
    "parse_outbound_rate_limit",
    "rate_limit_refusal",
)
