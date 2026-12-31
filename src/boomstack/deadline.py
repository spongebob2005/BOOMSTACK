"""One time limit for a whole scan.

Every size limit bounds one step, but a package can come close to all of them at once, and a slow
server can keep a download going for as long as it likes. A scan that never ends gives no decision
and blocks the build it was meant to protect, so all steps share one ``Deadline``.

Long loops call ``check`` and keep what they have found when it raises. Calls that cannot be
interrupted, such as a name lookup, go through ``run_until``, which stops waiting for them.
Reaching the deadline always leaves the scan incomplete: running out of time is no sign of safety.
"""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable
from typing import TypeVar

# How often a wait looks for Ctrl+C, which a plain join would hold back.
_WAKE_S = 0.1
# The stack size for new threads is one setting for the whole process.
_STACK_SIZE_LOCK = threading.Lock()

T = TypeVar("T")


class OutOfTime(Exception):
    """The deadline has passed. Not a kind of ValueError or OSError, which much code handles."""


class Deadline:
    """The moment by which a scan has to stop gathering evidence."""

    def __init__(
        self,
        seconds: float,
        *,
        at_most: float = math.inf,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """``at_most`` is how many seconds from now it can be put off to with ``extend``."""
        self._clock = clock
        now = clock()
        self._end = now + min(seconds, at_most)
        self._latest = now + at_most

    def remaining(self) -> float:
        """Seconds left, negative once the deadline has passed."""
        return self._end - self._clock()

    @property
    def expired(self) -> bool:
        return self.remaining() <= 0

    def check(self) -> None:
        if self.expired:
            raise OutOfTime

    def extend(self, seconds: float) -> None:
        self._end = min(self._end + seconds, self._latest)

    def sooner(self, seconds: float) -> Deadline:
        """A deadline for one step: ``seconds`` from now, but never later than this one."""
        return Deadline(min(seconds, self.remaining()), clock=self._clock)


NO_DEADLINE = Deadline(math.inf)


def run_until(
    deadline: Deadline,
    work: Callable[[], T],
    *,
    name: str,
    grace_s: float = 0.0,
    stack_bytes: int | None = None,
) -> T:
    """Run ``work`` in a thread of its own and return its result, or raise what it raises.

    Raises ``OutOfTime`` if it is still running ``grace_s`` seconds after the deadline. A thread
    cannot be stopped from outside, so ``work`` then goes on until it ends by itself or the
    process does; its result is dropped. ``stack_bytes`` gives it a larger stack than usual, which
    only a new thread can have.
    """
    results: list[T] = []
    errors: list[BaseException] = []

    def run() -> None:
        try:
            results.append(work())
        except BaseException as exc:
            errors.append(exc)

    # A daemon, so that the process can end without waiting for it.
    worker = threading.Thread(target=run, name=name, daemon=True)
    if stack_bytes is None:
        worker.start()
    else:
        # Without the lock, two scans starting together could each restore the other's size: one
        # would run with the small default stack, or every later thread would get the large one.
        with _STACK_SIZE_LOCK:
            default = threading.stack_size(stack_bytes)
            try:
                worker.start()
            finally:
                threading.stack_size(default)
    while worker.is_alive():
        left = deadline.remaining() + grace_s
        if left <= 0:
            raise OutOfTime
        worker.join(min(left, _WAKE_S))
    if errors:
        # Taken out of the list: the traceback of the error leads to this frame. If that led back to
        # the error, all that the work had read would stay in memory until a garbage collection.
        raise errors.pop()
    return results[0]
