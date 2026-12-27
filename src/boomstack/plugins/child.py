"""The process that runs one added plugin on one package. ``external.py`` starts it.

It gets the plugin and the package on stdin and writes one JSON document to stdout. Whatever the
plugin itself prints is dropped, because it would end up inside that document.
"""

from __future__ import annotations

import faulthandler
import itertools
import json
import os
import pickle
import sys
from types import ModuleType
from typing import Any

from ..models import PluginFinding
from .base import AnalysisContext, SkipPlugin

MAX_FINDINGS = 1000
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
    answer = json.dumps(run_source(source, plugin_id, context)).encode("ascii")
    with os.fdopen(answer_to, "wb") as out:
        out.write(answer)
    os._exit(0)  # without waiting for threads that the plugin left behind


def run_source(source: bytes, plugin_id: str, context: AnalysisContext) -> dict[str, Any]:
    try:
        module = ModuleType(_MODULE)
        sys.modules[_MODULE] = module  # where dataclasses and the like look for it
        exec(compile(source, f"{plugin_id}.py", "exec"), module.__dict__)  # noqa: S102
        produced = module.Plugin().analyse(context)
        findings = list(itertools.islice(produced, MAX_FINDINGS + 1))
        if len(findings) > MAX_FINDINGS:
            raise ValueError(f"more than {MAX_FINDINGS} findings")
        return {"findings": [_as_json(item) for item in findings]}
    except SkipPlugin as exc:
        return {"skipped": str(exc)}
    except BaseException as exc:  # noqa: BLE001 - also sys.exit(), which would look like an answer
        return {"error": f"{type(exc).__name__}: {exc}"}


def _as_json(item: Any) -> dict[str, Any]:
    if not isinstance(item, PluginFinding):
        raise TypeError(f"returned something other than a finding: {item!r}")
    return {
        "signal_id": item.signal_id,
        "severity": item.severity,
        "confidence": item.confidence,
        "evidence": [[e.kind, e.location, e.excerpt] for e in item.evidence],
        "explanation": item.explanation,
        "in_script": item.in_script,
        "at_start": item.at_start,
    }
