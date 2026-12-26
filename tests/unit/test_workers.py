"""Work in processes of its own: every task is answered, whatever happens to a process."""

import multiprocessing
import os
import signal
import subprocess
import sys
import threading
import time
from types import MappingProxyType

import pytest

from boomstack import workers
from boomstack.deadline import NO_DEADLINE, Deadline
from boomstack.workers import Failed, run_in_workers
from tests.fixtures import work
from tests.fixtures.work import describe, misbehave, nap


def run(work, shared, tasks, *, count=2, limit_s=60, grace_s=60, deadline=NO_DEADLINE):
    """The answers in the order of the tasks. There has to be exactly one for each."""
    answers = list(
        run_in_workers(
            work,
            shared,
            tasks,
            workers=count,
            limit_s=limit_s,
            grace_s=grace_s,
            deadline=deadline,
        )
    )
    assert sorted(index for index, _ in answers) == list(range(len(tasks)))
    assert multiprocessing.active_children() == []
    return [answer for _, answer in sorted(answers, key=lambda pair: pair[0])]


def test_tasks_share_processes_and_get_what_they_need(monkeypatch):
    monkeypatch.setattr(work, "IN_THE_TEST", True)
    # Read-only views are what configuration holds, and pickle refuses them.
    answers = run(describe, MappingProxyType({"a": 1}), ["x", "y", "z", "\ud800"], limit_s=30)
    assert [answer["task"] for answer in answers] == ["x", "y", "z", "\ud800"]
    assert {answer["seconds"] for answer in answers} == {30}
    assert all(answer["shared"] == {"a": 1} for answer in answers)
    assert not any(answer["copied"] for answer in answers)  # they start afresh
    pids = {answer["pid"] for answer in answers}
    assert len(pids) <= 2 and os.getpid() not in pids


def test_only_so_many_run_at_the_same_time():
    spans = run(nap, 0.3, range(6), count=3)
    together = [sum(start <= moment < end for start, end in spans) for moment, _ in spans]
    assert 2 <= max(together) <= 3


def test_near_the_end_a_task_gets_the_time_that_is_left():
    [answer] = run(describe, {}, ["x"], limit_s=600, deadline=Deadline(50))
    assert 40 < answer["seconds"] <= 50


def test_nothing_is_started_after_the_deadline(monkeypatch):
    monkeypatch.setattr(workers, "_Worker", None)
    answers = run(describe, {}, ["x", "y"], deadline=Deadline(0))
    assert answers == [Failed("the time limit was reached before its turn")] * 2


@pytest.mark.parametrize(
    ("task", "reason"),
    [
        ("end", "its process ended without an answer (exit code 3)"),
        ("raise", "ValueError: no such luck"),
        ("memory", "MemoryError"),
        ("object", "TypeError: Object of type object is not JSON serializable"),
        ("large", "its answer could not be read"),
    ],
)
def test_a_task_that_fails_costs_only_its_own_answer(task, reason, monkeypatch):
    monkeypatch.setattr(workers, "_MAX_ANSWER_BYTES", 1000)
    first, failed, *others = run(misbehave, "", ["a", task, "b", "c"], count=1)
    assert failed == Failed(reason)
    assert [first[0], *(name for name, _ in others)] == ["a", "b", "c"]


@pytest.mark.parametrize(
    ("shared", "reason"),
    [
        ({}, "its process ended without an answer (exit code 4)"),
        # More than fits into a pipe, so that somebody would have to read it.
        ({"a": "x" * 200_000}, "no process could be started for it: "),
    ],
)
def test_a_process_that_ends_while_it_starts_does_not_hold_up_the_others(
    shared, reason, monkeypatch
):
    ends = [sys.executable, "-c", "raise SystemExit(4)"]
    monkeypatch.setattr("multiprocessing.spawn.get_command_line", lambda **_: ends)
    monkeypatch.setattr(sys, "argv", ["boomstack"])  # is handed over as well
    monkeypatch.setattr(workers, "_START_S", 2)
    started = time.monotonic()
    answers = run(describe, shared, ["x", "y"], count=1)
    assert [answer.reason[: len(reason)] for answer in answers] == [reason] * 2
    assert time.monotonic() - started < 30


def test_a_task_that_does_not_stop_is_stopped(tmp_path):
    trace = tmp_path / "trace"
    started = time.monotonic()
    hung, other = run(misbehave, str(trace), ["hang", "a"], count=1, limit_s=2, grace_s=1)
    assert time.monotonic() - started < 30
    assert hung == Failed("it did not stop at the time limit, so it was ended")
    assert other[0] == "a"
    length = trace.stat().st_size
    assert length > 0
    time.sleep(0.2)
    assert trace.stat().st_size == length


def test_a_process_with_something_left_running_gets_no_other_task():
    first, second, third, fourth = run(misbehave, "", ["a", "thread", "b", "c"], count=1)
    assert first[1] == second[1]
    assert third[1] == fourth[1] != second[1]


def test_an_interrupt_is_left_to_the_process_that_started_the_others():
    [answer] = run(misbehave, "", ["interrupt"])
    assert answer[0] == "interrupt"


def test_an_interrupt_ends_the_wait_and_the_processes(tmp_path):
    trace = tmp_path / "trace"

    def interrupt():
        while not trace.exists():
            time.sleep(0.01)
        # As the systems do it for Ctrl+C. On Windows, os.kill would end the process instead.
        if os.name == "nt":
            signal.raise_signal(signal.SIGINT)
        else:
            os.kill(os.getpid(), signal.SIGINT)

    # Python leaves this out if the signal is ignored, as in what a shell script starts with "&".
    before = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        threading.Thread(target=interrupt, daemon=True).start()
        started = time.monotonic()
        with pytest.raises(KeyboardInterrupt):
            run(misbehave, str(trace), ["hang", "hang"])
        assert time.monotonic() - started < 30
    finally:
        signal.signal(signal.SIGINT, before)
    assert multiprocessing.active_children() == []


HANG = """
import sys
from boomstack.deadline import NO_DEADLINE
from boomstack.workers import run_in_workers
from tests.fixtures.work import misbehave

if __name__ == "__main__":
    limits = {"limit_s": 60, "grace_s": 60, "deadline": NO_DEADLINE}
    list(run_in_workers(misbehave, sys.argv[1], ["hang"], workers=1, **limits))
"""


def test_processes_do_not_outlive_the_one_that_started_them(tmp_path):
    trace, script = tmp_path / "trace", tmp_path / "hang.py"
    script.write_text(HANG)
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    parent = subprocess.Popen([sys.executable, str(script), str(trace)], env=env)  # noqa: S603
    end = time.monotonic() + 60
    while not trace.exists():
        assert parent.poll() is None and time.monotonic() < end
        time.sleep(0.05)
    parent.kill()
    parent.wait()
    length = -1
    while length != trace.stat().st_size:
        assert time.monotonic() < end
        length = trace.stat().st_size
        time.sleep(0.5)


def test_processes_end_when_nobody_waits_for_the_answers(tmp_path):
    trace = tmp_path / "trace"
    answers = run_in_workers(
        misbehave,
        str(trace),
        ["a", "hang"],
        workers=2,
        limit_s=60,
        grace_s=60,
        deadline=NO_DEADLINE,
    )
    assert next(answers)[1][0] == "a"
    answers.close()
    assert multiprocessing.active_children() == []


def test_a_process_that_cannot_be_started_is_a_task_without_an_answer(monkeypatch):
    def refuse(*_):
        raise OSError(12, "Not enough memory")

    monkeypatch.setattr(workers, "_Worker", refuse)
    answers = run(describe, {}, ["x", "y"])
    assert answers == [Failed("no process could be started for it: Not enough memory")] * 2


@pytest.mark.parametrize("before", [None, "", "0"])
def test_no_module_of_the_current_folder_runs(tmp_path, monkeypatch, before):
    if before is None:
        monkeypatch.delenv("PYTHONSAFEPATH", raising=False)
    else:
        monkeypatch.setenv("PYTHONSAFEPATH", before)
    ran = tmp_path / "ran"
    project = tmp_path / "project"
    project.mkdir()
    # Python imports these first when it starts a process for ``multiprocessing``.
    for name in ("multiprocessing", "struct", "pickle", "signal"):
        (project / f"{name}.py").write_text(f"open({str(ran)!r}, 'w')\nraise SystemExit(1)\n")
    monkeypatch.chdir(project)
    [answer] = run(describe, {}, ["x"])
    assert answer["task"] == "x"
    assert not ran.exists()
    assert os.environ.get("PYTHONSAFEPATH") == before
