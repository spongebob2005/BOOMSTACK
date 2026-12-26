"""What tests let worker processes do. A process imports this module, so it imports little."""

from __future__ import annotations

import os
import signal
import threading
import time
from pathlib import Path

IN_THE_TEST = False  # a test sets it for its own process


def describe(shared, task, seconds):
    return {
        "pid": os.getpid(),
        "shared": dict(shared),
        "task": task,
        "seconds": seconds,
        "copied": IN_THE_TEST,
    }


def nap(shared, task, seconds):
    started = time.time()
    time.sleep(shared)
    return [started, time.time()]


def misbehave(shared, task, seconds):
    """Do what ``task`` names; anything else is answered."""
    if task == "end":
        os._exit(3)
    if task == "raise":
        raise ValueError("no such luck")
    if task == "memory":
        raise MemoryError
    if task == "object":
        return object()
    if task == "large":
        return "x" * 10_000
    if task == "interrupt":
        signal.raise_signal(signal.SIGINT)
    if task == "thread":
        threading.Thread(target=time.sleep, args=(60,), daemon=True).start()
    if task == "hang":
        while True:  # and show it, so that a test can tell when it ends
            with Path(shared).open("a") as file:
                file.write(".")
            time.sleep(0.02)
    return [task, os.getpid()]


class FatalFetcher:
    """Serves canned bodies by URL, and ends its process when it is asked for ``fatal``."""

    def __init__(self, responses, fatal):
        self.responses = responses
        self.fatal = fatal

    def get(self, url, *, accept, max_bytes):
        if url == self.fatal:
            os._exit(7)
        return self.responses[url]
