"""nats-py's subscription callback contract, enforced inside test fakes.

nats-py refuses a non-coroutine ``cb`` (``Subscription._start``: "nats: must
use coroutine for subscriptions"). A fake ``subscribe`` that accepts any
callable let a sync heartbeat callback ship green and fail live, so
every fake client runs the REAL library check on what it is handed.
"""

from nats.aio.subscription import Subscription


def assert_nats_cb(cb) -> None:
    """Run nats-py's own Subscription._start check on ``cb`` (needs a running loop)."""
    if cb is None:
        return
    sub = Subscription(None, cb=cb)
    sub._start(None)
    task = getattr(sub, "_wait_for_msgs_task", None)
    if task is not None:
        task.cancel()
