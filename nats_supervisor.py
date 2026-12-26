"""Connection supervision primitives for the NATS adapter.

This module holds the pieces the adapter composes so that never happens again,
kept out of ``adapter.py`` (already far past the monolith limit):

- ``Backoff``: exponential delay with jitter, a floor and a cap. Never zero,
  never above the cap, never gives up.
- ``Health``: consecutive-failure tracking with an explicit unhealthy state, so
  "retrying forever" is visible instead of silent.
- ``client_is_dead`` / ``client_is_down``: the callback-free checks the
  watchdog and the rotator run.
- ``close_client``: close a client AND its socket, even one nats-py already
  marked CLOSED without closing the socket (its ``close()`` is then a no-op).

Nothing here logs secrets: reasons are short strings the caller chooses
(exception type names, our own wording).
"""

from __future__ import annotations

import asyncio
import random
import time
from typing import Any, Callable, Dict, Optional

# Failover / rebuild backoff: 1 s doubling to a 60 s cap, with jitter.
BACKOFF_BASE_S = 1.0
BACKOFF_CAP_S = 60.0
# Consecutive failed rebuilds before the adapter reports itself unhealthy. At the
# 1 s..60 s schedule five failures span roughly 15-30 s.
UNHEALTHY_AFTER_FAILURES = 5
# A client that is not connected (nats-py reconnecting in place) for this long is
# unhealthy too, even though no rebuild has failed.
UNHEALTHY_AFTER_DISCONNECTED_S = 120.0
# How often the watchdog checks the client.
WATCHDOG_INTERVAL_S = 10.0
# How long close_client waits for a socket to finish closing.
CLOSE_WAIT_S = 2.0


class Backoff:
    """Exponential backoff with "equal jitter": attempt n waits a uniform delay in
    ``[d/2, d]`` where ``d = min(cap, base * 2**n)``. The floor is ``base/2`` so a
    retry loop can never spin; the cap holds forever after it is reached."""

    def __init__(
        self,
        base: float = BACKOFF_BASE_S,
        cap: float = BACKOFF_CAP_S,
        rng: Callable[[], float] = random.random,
    ) -> None:
        base = float(base)
        cap = float(cap)
        if base <= 0:
            raise ValueError("backoff base must be > 0")
        self.base = base
        self.cap = max(cap, base)
        self._rng = rng
        self.attempt = 0

    def ceiling(self) -> float:
        """The un-jittered delay for the current attempt."""
        # 2**n overflows a float only past n ~ 1000; clamp n well before that.
        return min(self.cap, self.base * (2.0 ** min(self.attempt, 64)))

    def next(self) -> float:
        d = self.ceiling()
        self.attempt += 1
        return d / 2.0 + (d / 2.0) * self._rng()

    def reset(self) -> None:
        self.attempt = 0


class Health:
    """Consecutive-failure tracker with an explicit unhealthy state.

    ``record_failure`` returns True on the call that crosses into unhealthy, and
    ``record_success`` returns True on the call that recovers, so the caller logs
    each transition exactly once (one ERROR per outage, not one per retry)."""

    def __init__(
        self,
        unhealthy_after: int = UNHEALTHY_AFTER_FAILURES,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.unhealthy_after = max(1, int(unhealthy_after))
        self._clock = clock
        self.consecutive_failures = 0
        self.total_failures = 0
        self.unhealthy = False
        self.reason: Optional[str] = None
        self.last_failure_at: Optional[float] = None
        self.last_ok_at: Optional[float] = None
        self.unhealthy_since: Optional[float] = None

    def record_failure(self, reason: str) -> bool:
        self.consecutive_failures += 1
        self.total_failures += 1
        self.last_failure_at = self._clock()
        self.reason = str(reason)[:200]
        if not self.unhealthy and self.consecutive_failures >= self.unhealthy_after:
            return self.mark_unhealthy(self.reason)
        return False

    def mark_unhealthy(self, reason: str) -> bool:
        """Unhealthy now, whatever the failure count (e.g. disconnected too long).
        True only on the transition."""
        self.reason = str(reason)[:200]
        if self.unhealthy:
            return False
        self.unhealthy = True
        self.unhealthy_since = self._clock()
        return True

    def record_success(self) -> bool:
        recovered = self.unhealthy
        self.consecutive_failures = 0
        self.unhealthy = False
        self.unhealthy_since = None
        self.reason = None
        self.last_ok_at = self._clock()
        return recovered

    def snapshot(self) -> Dict[str, Any]:
        return {
            "healthy": not self.unhealthy,
            "consecutive_failures": self.consecutive_failures,
            "total_failures": self.total_failures,
            "reason": self.reason,
            "unhealthy_since": self.unhealthy_since,
            "last_failure_at": self.last_failure_at,
            "last_ok_at": self.last_ok_at,
        }


def client_is_dead(nc: Any) -> bool:
    """True when ``nc`` can never deliver again without a rebuild: there is no
    client, or nats-py has it in CLOSED (it never reconnects from there). A client
    that is RECONNECTING is not dead: nats-py is still working on it."""
    if nc is None:
        return True
    try:
        return bool(getattr(nc, "is_closed", False))
    except Exception:
        return True


def client_is_down(nc: Any) -> bool:
    """True when ``nc`` cannot deliver right now: dead, or nats-py is still
    reconnecting it in place."""
    if client_is_dead(nc):
        return True
    try:
        return not bool(getattr(nc, "is_connected", False))
    except Exception:
        return True


async def close_client(nc: Any, wait_s: float = CLOSE_WAIT_S) -> None:
    """Close ``nc`` and its socket, best-effort; never raises (cancellation
    still propagates).

    nats-py's ``close()`` returns early on a client already in CLOSED, and the
    close reaches CLOSED but dies in ``transport.drain()`` before it closes
    the socket. So after ``close()`` the transport is closed explicitly too;
    closing an already-closed transport is harmless."""
    if nc is None:
        return
    try:
        await nc.close()
    except Exception:
        pass
    try:
        transport = getattr(nc, "_transport", None)
    except Exception:
        return
    if transport is None:
        return
    try:
        transport.close()
    except Exception:
        pass
    try:
        await asyncio.wait_for(transport.wait_closed(), wait_s)
    except Exception:
        pass
