"""Do pieces of work that do not depend on each other in processes of their own, a few at a time.

Processes rather than threads, for three reasons. Python runs one thread at a time, so threads
would not make the analysis of code faster. The parsers are native code, and a source that crashes
one ends its process: that must cost one answer and not all of them. And work that does not stop by
itself can be ended from outside, which a thread cannot.

An answer comes back as JSON. The process that gives it has read untrusted data, and to read a
pickle is to run what it says.
"""

from __future__ import annotations

import errno
import json
import multiprocessing
import os
import signal
import threading
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from multiprocessing.connection import Connection, wait
from multiprocessing.reduction import ForkingPickler
from types import MappingProxyType
from typing import Any

from .deadline import Deadline, OutOfTime, run_until
from .untrusted import parse_json

# Windows cannot wait for more than 63 things at once, and there are two for each process.
_MAX_WORKERS = 30
_MAX_ANSWER_BYTES = 64 * 1024 * 1024
# How long a process may take to load the program, and to end after it was stopped.
_START_S = 60.0
_STOP_S = 5.0
_SAFE_PATH = "PYTHONSAFEPATH"


@dataclass(frozen=True, slots=True)
class Failed:
    """There is no answer."""

    reason: str


def run_in_workers(
    work: Callable[[Any, Any, float], Any],
    shared: Any,
    tasks: Sequence[Any],
    *,
    workers: int,
    limit_s: float,
    grace_s: float,
    deadline: Deadline,
) -> Iterator[tuple[int, Any | Failed]]:
    """Call ``work(shared, task, seconds)`` for every task; yield its position and the answer.

    Answers come in the order in which they are ready. ``work`` has to be a function of a module,
    and to return something that JSON can hold. It is told how many seconds it has: ``limit_s``, or
    less near the end of ``deadline``. If it is not done ``grace_s`` seconds after that, its process
    is stopped. A task whose turn does not come before the deadline is not started.
    """
    workers = max(1, min(workers, _MAX_WORKERS))
    waiting = deque(enumerate(tasks))
    idle: list[_Worker] = []
    busy: dict[_Worker, tuple[int, Deadline]] = {}
    started: set[_Worker] = set()

    def finish(worker: _Worker) -> None:
        started.discard(worker)
        worker.stop()

    try:
        while waiting or busy:
            while waiting and len(busy) < workers:
                index, task = waiting.popleft()
                seconds = min(limit_s, deadline.remaining())
                if seconds <= 0:
                    yield index, Failed("the time limit was reached before its turn")
                    continue
                try:
                    worker = idle.pop() if idle else _Worker(work, shared)
                except OSError as exc:
                    problem = exc.strerror or type(exc).__name__
                    yield index, Failed(f"no process could be started for it: {problem}")
                    continue
                started.add(worker)
                worker.give(task, seconds)
                busy[worker] = (index, Deadline(seconds + grace_s))
            if not busy:
                continue
            patience = min(limit.remaining() for _, limit in busy.values())
            signs = [sign for worker in busy for sign in worker.signs]
            ready = wait(signs, max(0.0, patience))
            for worker in [worker for worker in busy if not worker.signs.isdisjoint(ready)]:
                index, _ = busy.pop(worker)
                answer, reusable = worker.answer()
                if reusable:
                    idle.append(worker)
                else:
                    finish(worker)
                yield index, answer
            for worker, (index, limit) in list(busy.items()):
                if limit.expired:
                    del busy[worker]
                    finish(worker)
                    yield index, Failed("it did not stop at the time limit, so it was ended")
    finally:
        for worker in list(started):
            finish(worker)


class _Worker:
    """One process that does one task after another. Raises ``OSError`` if it cannot be started."""

    def __init__(self, work: Callable[[Any, Any, float], Any], shared: Any) -> None:
        # The same way on every system. A copy of this process ("fork") would inherit locks held by
        # threads that do not exist in it.
        context = multiprocessing.get_context("spawn")
        self._connection, theirs = context.Pipe()
        # A daemon, so that it ends with this process.
        self._process = context.Process(target=_serve, args=(theirs, work, shared), daemon=True)
        try:
            with _safe_import_path():
                # Python hands over what the process needs and would wait forever if it ended, or
                # got stuck, before it had read all of that.
                run_until(Deadline(_START_S), self._process.start, name="start")
        except OutOfTime as exc:
            self._connection.close()
            raise TimeoutError(errno.ETIMEDOUT, "it did not start in time") from exc
        except BaseException:
            self._connection.close()
            raise
        finally:
            theirs.close()
        # An answer has arrived, or the process has ended. The connection alone does not tell: on
        # Windows it stays open if the process ends before it has taken over its side.
        self.signs = frozenset((self._connection, self._process.sentinel))

    def give(self, task: Any, seconds: float) -> None:
        try:
            self._connection.send((task, seconds))
        except OSError:
            return  # the process has ended, and asking for the answer will show it

    def answer(self) -> tuple[Any | Failed, bool]:
        """The answer, and whether the process can be given another task. For after a sign."""
        try:
            if not self._connection.poll():
                raise EOFError
            problem, answer, reusable = parse_json(self._connection.recv_bytes(_MAX_ANSWER_BYTES))
        except (EOFError, ConnectionError):
            self._process.join(_STOP_S)
            code = self._process.exitcode
            return Failed(f"its process ended without an answer (exit code {code})"), False
        except (OSError, ValueError):
            return Failed("its answer could not be read"), False
        return (Failed(problem) if problem else answer), reusable

    def stop(self) -> None:
        self._connection.close()
        self._process.kill()
        self._process.join(_STOP_S)


def _serve(connection: Connection, work: Callable[[Any, Any, float], Any], shared: Any) -> None:
    # Ctrl+C reaches every process in a terminal. Only the one that started this one acts on it.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    threading.Thread(target=_end_with_parent, daemon=True).start()
    while True:
        try:
            task, seconds = connection.recv()
        except (EOFError, OSError):
            return
        try:
            answer = json.dumps(["", work(shared, task, seconds), _nothing_left_running()])
        except Exception as exc:  # noqa: BLE001 - whatever went wrong, there is no answer
            problem = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
            answer = json.dumps([problem, None, _nothing_left_running()])
        try:
            connection.send_bytes(answer.encode("ascii"))
        except OSError:
            return


def _end_with_parent() -> None:
    """End this process when the one that started it is gone, however that one ended.

    Without this, a stopped scan would leave its processes at work until their time limit.
    """
    parent = multiprocessing.parent_process()
    if parent is not None:
        wait([parent.sentinel])
        os._exit(1)


def _nothing_left_running() -> bool:
    """False if the task left a thread behind that did not stop at its time limit.

    It would go on taking time and memory from the tasks that follow.
    """
    return threading.active_count() == 2  # this one, and the one that watches the parent


@contextmanager
def _safe_import_path() -> Iterator[None]:
    """Keep the current folder off the import path of a process that is started meanwhile.

    Python looks there first when it starts one, before it takes over the path of this process. In
    a project folder, a ``multiprocessing.py`` that belongs to the project would run.
    """
    before = os.environ.get(_SAFE_PATH)
    os.environ[_SAFE_PATH] = "1"
    try:
        yield
    finally:
        if before is None:
            del os.environ[_SAFE_PATH]
        else:
            os.environ[_SAFE_PATH] = before


def _read_only(values: dict[Any, Any]) -> Mapping[Any, Any]:
    return MappingProxyType(values)


# Configuration and the like hold read-only views, which pickle refuses.
ForkingPickler.register(MappingProxyType, lambda view: (_read_only, (dict(view),)))
