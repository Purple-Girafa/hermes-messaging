"""turn state behind delivery receipts.

The tracker must never claim "idle" without evidence: unavailable hooks and a
turn whose end never fired read as unknown. A busy gateway reports the turn age.
"""

import importlib.util
from pathlib import Path

# Checkout layout: tests/ beside the module; CI flat layout (/tmp/verify): same dir.
_here = Path(__file__).resolve().parent
_path = next(p for p in (_here / "turn_state.py", _here.parent / "turn_state.py") if p.exists())
_spec = importlib.util.spec_from_file_location("turn_state", _path)
turn_state = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(turn_state)


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def _tracker():
    clock = Clock()
    tr = turn_state.TurnTracker(clock=clock, max_age_s=600)
    tr.available = True
    return tr, clock


def test_idle_when_no_turn_runs():
    tr, _ = _tracker()
    assert tr.describe() == turn_state.REASON_IDLE


def test_busy_reports_turn_age_and_says_gateway_not_session():
    tr, clock = _tracker()
    tr.on_turn_start(session_id="s1", turn_id="t1", platform="telegram", parent_session_id="")
    clock.t += 41
    reason = tr.describe()
    assert "(41s)" in reason and "on this gateway" in reason and "if it is the target session" in reason
    assert "your session" not in reason


def test_post_llm_call_clears_the_turn():
    tr, clock = _tracker()
    tr.on_turn_start(session_id="s1", turn_id="t1")
    tr.on_turn_end(session_id="s1", turn_id="t1")
    assert tr.describe() == turn_state.REASON_IDLE


def test_interrupted_run_end_clears_the_turn():
    tr, _ = _tracker()
    tr.on_turn_start(session_id="s1", turn_id="t1")
    tr.on_turn_end(session_id="s1", turn_id="t1", interrupted=True)  # on_session_end
    assert tr.describe() == turn_state.REASON_IDLE


def test_end_after_compression_changed_session_id_still_clears_by_turn_id():
    tr, _ = _tracker()
    tr.on_turn_start(session_id="s1", turn_id="t1")
    tr.on_turn_end(session_id="s1-compressed-child", turn_id="t1")
    assert tr.describe() == turn_state.REASON_IDLE


def test_end_without_turn_id_clears_that_sessions_turns_only():
    tr, _ = _tracker()
    tr.on_turn_start(session_id="s1", turn_id="t1")
    tr.on_turn_start(session_id="s2", turn_id="t2")
    tr.on_turn_end(session_id="s1")
    assert "a turn is running" in tr.describe()  # s2 still running
    tr.on_turn_end(session_id="s2")
    assert tr.describe() == turn_state.REASON_IDLE


def test_subagent_turns_are_not_tracked():
    tr, _ = _tracker()
    tr.on_turn_start(session_id="child", turn_id="t9", parent_session_id="s1")
    assert tr.describe() == turn_state.REASON_IDLE


def test_oldest_turn_age_is_reported():
    tr, clock = _tracker()
    tr.on_turn_start(session_id="s1", turn_id="t1")
    clock.t += 100
    tr.on_turn_start(session_id="s2", turn_id="t2")
    clock.t += 5
    assert "(105s)" in tr.describe()


def test_a_turn_whose_end_never_fired_ages_out_as_unknown_not_idle():
    tr, clock = _tracker()
    tr.on_turn_start(session_id="s1", turn_id="t1")
    clock.t += 601  # past max_age_s
    assert tr.describe() == turn_state.REASON_UNKNOWN


def test_unavailable_hooks_report_unknown_not_idle():
    tr, _ = _tracker()
    tr.available = False
    assert tr.describe() == turn_state.REASON_UNKNOWN


def test_register_hooks_wires_all_three_and_marks_available():
    class Ctx:
        def __init__(self):
            self.hooks = []

        def register_hook(self, name, cb):
            self.hooks.append(name)

    ctx, tr = Ctx(), turn_state.TurnTracker()
    assert turn_state.register_hooks(ctx, tr) is True
    assert ctx.hooks == ["pre_llm_call", "post_llm_call", "on_session_end"] and tr.available


def test_register_hooks_failure_leaves_tracker_unknown():
    class OldCtx:
        def register_hook(self, name, cb):
            raise ValueError(f"unknown hook {name}")

    tr = turn_state.TurnTracker()
    tr.available = True  # even if previously set, a failure must clear it
    assert turn_state.register_hooks(OldCtx(), tr) is False
    assert tr.describe() == turn_state.REASON_UNKNOWN


def test_hook_events_without_turn_id_are_ignored_at_start():
    tr, _ = _tracker()
    tr.on_turn_start(session_id="s1")  # nothing to key on
    assert tr.describe() == turn_state.REASON_IDLE


def test_a_new_start_for_the_same_session_drops_a_leaked_turn():
    # The earlier turn exited on an early-return path (no end hook fired).
    tr, clock = _tracker()
    tr.on_turn_start(session_id="s1", turn_id="t1")
    clock.t += 300
    tr.on_turn_start(session_id="s1", turn_id="t2")
    clock.t += 4
    assert "(4s)" in tr.describe()  # t1 is gone, not reported as a 304s turn
    tr.on_turn_end(session_id="s1", turn_id="t2")
    assert tr.describe() == turn_state.REASON_IDLE


def test_on_turn_start_returns_none_so_nothing_is_injected_into_the_prompt():
    tr, _ = _tracker()
    assert tr.on_turn_start(session_id="s1", turn_id="t1") is None


def test_default_age_out_is_one_hour():
    assert turn_state.TurnTracker()._max_age_s == 3600.0


def test_register_hooks_refuses_when_core_does_not_know_the_hooks(monkeypatch):
    class Ctx:
        def register_hook(self, name, cb):  # core stores unknown names silently
            pass

    monkeypatch.setattr(turn_state, "_core_knows_hooks", lambda: False)
    tr = turn_state.TurnTracker()
    assert turn_state.register_hooks(Ctx(), tr) is False
    assert tr.describe() == turn_state.REASON_UNKNOWN
