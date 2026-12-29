"""The process that runs one added plugin on one package. ``external.py`` starts it.

It gets the plugin and the package on stdin and writes one JSON document to stdout. Whatever the
plugin itself prints is dropped, because it would end up inside that document.
"""

from __future__ import annotations

import faulthandler
import json
import os
import pickle
import sys
from collections import Counter
from collections.abc import Iterable
from types import ModuleType
from typing import Any

from ..models import PluginFinding, Severity
from .base import AnalysisContext, SkipPlugin

# The package decides how much a plugin finds, so what is over a limit is left out. It is no error:
# that would silence the plugin. Texts are cut for the same reason.
MAX_OF_A_SIGNAL = 20  # and of one severity
MAX_SIGNALS = 50  # counted once for each severity
MAX_EVIDENCE = 10
MAX_TEXT = 500
_MODULE = "boomstack_added_plugin"
# The process that started this one stops it at the time limit. If that one is gone, it ends by
# itself this much later, even in the middle of a call that never returns to Python.
_ORPHAN_S = 10


def main() -> None:
    answer_to = os.dup(1)  # not inherited by programs that the plugin starts
    nowhere = os.open(os.devnull, os.O_RDWR)
    os.dup2(nowhere, 1)
    # Written by the process that started this one, from records of its own.
    source, plugin_id, timeout_s, context = pickle.load(sys.stdin.buffer)  # noqa: S301
    faulthandler.dump_traceback_later(timeout_s + _ORPHAN_S, exit=True, file=nowhere)
    answer = run_source(source, plugin_id, context).encode("ascii")
    with os.fdopen(answer_to, "wb") as out:
        out.write(answer)
    os._exit(0)  # without waiting for threads that the plugin left behind


def run_source(source: bytes, plugin_id: str, context: AnalysisContext) -> str:
    """The answer of the plugin as JSON, or what went wrong."""
    try:
        module = ModuleType(_MODULE)
        sys.modules[_MODULE] = module  # where dataclasses and the like look for it
        exec(compile(source, f"{plugin_id}.py", "exec"), module.__dict__)  # noqa: S102
        produced = module.Plugin().analyse(context)
        findings, alike, others = _strongest(produced)
        # In here, because a finding can hold values that JSON has no form for.
        return json.dumps(
            {
                "findings": [_as_json(item) for item in findings],
                "more_alike": alike,
                "more_others": others,
            }
        )
    except SkipPlugin as exc:
        return json.dumps({"skipped": _short(str(exc))})
    except BaseException as exc:  # noqa: BLE001 - also sys.exit(), which would look like an answer
        return json.dumps({"error": _short(f"{type(exc).__name__}: {exc}")})


def _strongest(produced: Iterable[Any]) -> tuple[list[PluginFinding], int, int]:
    """The findings to report, how many more there were like them, and how many of other signals.

    The score needs the strongest finding, and a policy can name any signal. So the most certain
    findings of each signal and severity are kept, and more of the same would change nothing.
    Signals over the limit share the room of one. The strongest finding is kept even then, but one
    that a policy names could be missing.
    """
    kept: dict[tuple[str | None, Severity], list[PluginFinding]] = {}
    cut: Counter[bool] = Counter()  # by whether it was among the signals over the limit
    for item in produced:
        if not isinstance(item, PluginFinding):
            raise TypeError(f"returned something other than a finding: {item!r}")
        key = (item.signal_id, Severity(item.severity))
        if key not in kept and len(kept) >= MAX_SIGNALS:
            key = (None, key[1])
        same = kept.setdefault(key, [])
        same.append(item)
        if len(same) >= 2 * MAX_OF_A_SIGNAL:
            cut[key[0] is None] += _cut(same)
    for key, same in kept.items():
        cut[key[0] is None] += _cut(same)
    return [item for same in kept.values() for item in same], cut[False], cut[True]


def _cut(findings: list[PluginFinding]) -> int:
    over = max(0, len(findings) - MAX_OF_A_SIGNAL)
    if over:
        findings.sort(key=lambda item: -item.confidence)
        del findings[MAX_OF_A_SIGNAL:]
    return over


def _short(value: Any) -> Any:
    if isinstance(value, str) and len(value) > MAX_TEXT:
        return value[: MAX_TEXT - 3] + "..."
    return value


def _as_json(item: PluginFinding) -> dict[str, Any]:
    evidence = item.evidence[:MAX_EVIDENCE]
    return {
        "signal_id": _plain("signal_id", item.signal_id),
        "severity": item.severity,
        "confidence": _plain("confidence", item.confidence),
        "evidence": [
            [_plain(name, _short(getattr(e, name))) for name in ("kind", "location", "excerpt")]
            for e in evidence
        ],
        "explanation": _plain("explanation", _short(item.explanation)),
        "in_script": _plain("in_script", item.in_script),
        "at_start": _plain("at_start", item.at_start),
    }


def _plain(name: str, value: Any) -> Any:
    """``value``, if JSON has a form for it. What it may be is checked where the answer is read."""
    if value is None or isinstance(value, str | int | float):
        return value
    raise TypeError(f"{name} has to be a plain value, got {value!r}")
