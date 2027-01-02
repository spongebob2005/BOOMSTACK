"""The time limit one scan has, and the helper that stops waiting for a step."""

import contextlib
import gc
import threading
import time
import weakref

import pytest

from boomstack.deadline import NO_DEADLINE, Deadline, OutOfTime, run_until


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_a_deadline_counts_down_and_then_raises():
    clock = Clock()
    deadline = Deadline(10, clock=clock)
    clock.now += 9
    assert deadline.remaining() == pytest.approx(1)
    deadline.check()
    clock.now += 1
    assert deadline.expired
    with pytest.raises(OutOfTime):
        deadline.check()


@pytest.mark.parametrize(("seconds", "expected"), [(3, 3), (60, 10)])
def test_a_step_never_gets_more_time_than_the_scan_has_left(seconds, expected):
    assert Deadline(10, clock=Clock()).sooner(seconds).remaining() == pytest.approx(expected)


def test_a_deadline_can_be_put_off_but_not_beyond_what_was_set():
    clock = Clock()
    deadline = Deadline(10, at_most=60, clock=clock)
    clock.now += 4
    deadline.extend(20)
    assert deadline.remaining() == pytest.approx(26)
    deadline.extend(1000)
    assert deadline.remaining() == pytest.approx(56)
    assert Deadline(100, at_most=60, clock=clock).remaining() == pytest.approx(60)


def test_no_deadline_never_expires():
    assert not NO_DEADLINE.expired
    assert NO_DEADLINE.sooner(5).remaining() == pytest.approx(5)


def test_a_result_or_an_error_comes_back_from_the_thread():
    assert run_until(NO_DEADLINE, threading.current_thread, name="step").name == "step"

    def fail():
        raise KeyError("boom")

    with pytest.raises(KeyError, match="boom"):
        run_until(NO_DEADLINE, fail, name="step")


def test_what_failed_work_had_read_is_not_kept_with_its_error():
    class Document:
        pass

    seen = []

    def fail():
        document = Document()
        seen.append(weakref.ref(document))
        raise ValueError("too large")

    gc.disable()  # it would hide that something is kept
    try:
        with contextlib.suppress(ValueError):
            run_until(NO_DEADLINE, fail, name="step")
        assert seen[0]() is None
    finally:
        gc.enable()


def test_waiting_ends_at_the_deadline_though_the_work_does_not():
    release = threading.Event()
    started = time.monotonic()
    try:
        with pytest.raises(OutOfTime):
            run_until(Deadline(0.2), release.wait, name="stuck")
        assert time.monotonic() - started < 5
    finally:
        release.set()


def test_the_grace_period_lets_work_hand_over_what_it_has():
    deadline = Deadline(0.05)

    def stops_itself():
        while not deadline.expired:
            time.sleep(0.01)
        time.sleep(0.05)
        return "partial"

    assert run_until(deadline, stops_itself, name="step", grace_s=10) == "partial"


def test_the_stack_size_is_restored_when_the_work_fails():
    before = threading.stack_size()

    def fail():
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        run_until(NO_DEADLINE, fail, name="deep", stack_bytes=8 * 1024 * 1024)
    assert threading.stack_size() == before


def test_threads_started_together_do_not_mix_up_the_stack_size(monkeypatch):
    set_size = threading.stack_size
    before = set_size()
    enlarged = 8 * 1024 * 1024
    sizes = []

    def slow_to_return(size):
        previous = set_size(size)
        sizes.append(size)
        time.sleep(0.1)  # long enough for the other caller to change it too, if it could
        return previous

    monkeypatch.setattr(threading, "stack_size", slow_to_return)

    def deep():
        run_until(NO_DEADLINE, lambda: None, name="deep", stack_bytes=enlarged)

    callers = [threading.Thread(target=deep) for _ in range(2)]
    try:
        for caller in callers:
            caller.start()
        for caller in callers:
            caller.join()
        assert set_size() == before
    finally:
        set_size(before)
    assert sizes == [enlarged, before, enlarged, before]
