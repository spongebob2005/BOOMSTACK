"""Run a plugin that was added with ``boomstack plugin add``, in a process of its own.

The process is there so that a faulty plugin cannot take the scan with it: it cannot change what
other checks found or the decision, and it is stopped at its time limit. Its answer is JSON, and
every value in it is checked. It cannot lower the risk either, as findings only ever add to it.

It is NOT a sandbox. The plugin runs as the user who runs BoomStack, and can read their files and
use the network. Of their environment variables, where tokens are often kept, it only gets those
in ``_ENVIRONMENT``.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field
from multiprocessing.reduction import ForkingPickler
from typing import Any, get_args

# Not used by name: it registers how the read-only views in a context are pickled.
from .. import workers  # noqa: F401
from ..models import Ecosystem, Evidence, EvidenceKind, PluginFinding, Severity
from ..untrusted import parse_json
from .api import signal_family
from .base import AnalysisContext, PartialFindings, SkipPlugin
from .child import MAX_EVIDENCE, MAX_OF_A_SIGNAL, MAX_SIGNALS, MAX_TEXT

# In isolated mode Python takes no folder and no setting from its surroundings. The import path is
# that of this process, so that the plugin finds the same BoomStack and the same libraries.
_START = (
    "import json, sys; sys.path[:] = json.loads(sys.argv[1]); "
    "from boomstack.plugins.child import main; main()"
)
# What Python and the libraries of the system need. Everything else could be a secret.
_ENVIRONMENT = frozenset(
    {
        *("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR", "LD_LIBRARY_PATH"),
        *("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "USERPROFILE", "TEMP", "TMP"),
    }
)
_MAX_FINDINGS = MAX_OF_A_SIGNAL * (MAX_SIGNALS + len(Severity))
# More than the longest answer that ``child.py`` gives, with every character written as an escape.
_MAX_ANSWER_BYTES = 128 * 1024 * 1024


class PluginFailed(Exception):  # noqa: N818 (the name is shown in reports)
    """An added plugin gave no answer that can be used."""


@dataclass(frozen=True, slots=True)
class ExternalPlugin:
    """A ``Plugin`` like the built-in ones, whose code runs elsewhere."""

    id: str
    version: str
    mandatory: bool
    ecosystems: frozenset[Ecosystem]
    summary: str
    sha256: str  # of ``source``
    source: bytes = field(repr=False)
    timeout_s: int

    def analyse(self, context: AnalysisContext) -> Iterable[PluginFinding]:
        answer = self._ask(context)
        if "skipped" in answer:
            raise SkipPlugin(_text(answer["skipped"], "reason"))
        if "error" in answer:
            raise PluginFailed(_text(answer["error"], "error"))
        findings = answer.get("findings")
        if not isinstance(findings, list) or len(findings) > _MAX_FINDINGS:
            raise PluginFailed("its answer has no usable list of findings")
        try:
            usable = [self._finding(item) for item in findings]
        except (KeyError, TypeError, ValueError) as exc:
            raise PluginFailed(f"a finding cannot be used: {exc}") from exc
        if answer.get("more_others"):
            reason = "it found more kinds of signals than a report holds"
            raise PartialFindings(reason, usable, decisive=True)
        if answer.get("more_alike"):
            reason = "it found more of the same, which changes nothing in the decision"
            raise PartialFindings(reason, usable, decisive=False)
        return usable

    def _ask(self, context: AnalysisContext) -> dict[str, Any]:
        task = bytes(ForkingPickler.dumps((self.source, self.id, self.timeout_s, context)))
        paths = json.dumps([os.path.abspath(entry) for entry in sys.path if entry])
        try:
            done = subprocess.run(  # noqa: S603 - this Python, and nothing from the package
                [sys.executable, "-I", "-c", _START, paths],
                input=task,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env={k: v for k, v in os.environ.items() if k.upper() in _ENVIRONMENT},
                timeout=self.timeout_s,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise PluginFailed(
                f"it did not finish within {self.timeout_s} seconds (limits.plugin_timeout_s)"
            ) from exc
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            raise PluginFailed(f"its process could not be started: {reason}") from exc
        if done.returncode != 0 or not done.stdout:
            raise PluginFailed(f"its process ended without an answer (exit code {done.returncode})")
        if len(done.stdout) > _MAX_ANSWER_BYTES:
            raise PluginFailed("its answer is too large")
        try:
            answer = parse_json(done.stdout)
        except ValueError as exc:
            raise PluginFailed("its answer could not be read") from exc
        if not isinstance(answer, dict):
            raise PluginFailed("its answer could not be read")
        return answer

    def _finding(self, item: dict[str, Any]) -> PluginFinding:
        family = signal_family(self.id)
        signal_id = _text(item["signal_id"], "signal_id")
        if not signal_id.startswith(f"{family}."):
            raise ValueError(f"signal_id has to start with '{family}.', got {signal_id!r}")
        confidence = item["confidence"]
        if isinstance(confidence, bool) or not isinstance(confidence, int | float):
            raise ValueError(f"confidence has to be a number, got {confidence!r}")
        in_script, at_start = item["in_script"], item["at_start"]
        if in_script not in (None, True, False) or at_start not in (True, False):
            raise ValueError("in_script and at_start have to be true or false")
        return PluginFinding(
            plugin_id=self.id,
            plugin_version=self.version,
            status="finding",
            signal_id=signal_id,
            severity=Severity(item["severity"]),
            confidence=float(confidence),
            evidence=tuple(_evidence(*entry) for entry in item["evidence"][:MAX_EVIDENCE]),
            explanation=_text(item["explanation"], "explanation"),
            in_script=None if in_script is None else bool(in_script),
            at_start=bool(at_start),
        )


def _evidence(kind: Any, location: Any, excerpt: Any) -> Evidence:
    if kind not in get_args(EvidenceKind):
        raise ValueError(f"unknown kind of evidence: {kind!r}")
    return Evidence(kind, _text(location, "location"), _text(excerpt, "excerpt"))


def _text(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} has to be a text, got {value!r}"[:MAX_TEXT])
    return value if len(value) <= MAX_TEXT else value[: MAX_TEXT - 3] + "..."
