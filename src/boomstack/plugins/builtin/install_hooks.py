"""Findings for what a package runs at install time.

Install scripts are where most malicious npm packages act: MalPacDetector (Wang et al., IEEE TIFS
2025, Fig. 6) reports that install-script features are close to zero for benign packages. Every
severity here is a placeholder set before any evaluation.
"""

from __future__ import annotations

from collections.abc import Iterable

from ...features.schema import (
    KIND_HOOK,
    KIND_IMPLICIT_GYP,
    KIND_SCRIPT_ENCODED,
    KIND_SCRIPT_INLINE,
    KIND_SCRIPT_IP,
    KIND_SCRIPT_NETWORK,
    KIND_SCRIPT_REMOTE_EXEC,
    KIND_SCRIPT_RUNS_EXTERNAL,
    KIND_SCRIPT_RUNS_FILE,
    KIND_SCRIPT_RUNS_JS,
    KIND_SCRIPT_RUNS_UNREADABLE,
    KIND_SCRIPT_SECRETS,
    KIND_SCRIPT_SENSITIVE_PATH,
)
from ...models import Evidence, PluginFinding, Severity
from ..base import AnalysisContext, evidence_of, make_finding

# Structural facts are certain; classifying shell text with patterns is not.
_STRUCTURAL = 1.0
_PATTERN = 0.9

# kind -> (signal, severity, confidence, explanation)
_SIGNALS: dict[str, tuple[str, Severity, float, str]] = {
    KIND_HOOK: (
        "hooks.present",
        Severity.LOW,
        _STRUCTURAL,
        "The package runs a script when it is installed.",
    ),
    KIND_IMPLICIT_GYP: (
        "hooks.implicit_node_gyp",
        Severity.LOW,
        _STRUCTURAL,
        "binding.gyp at the package root makes npm run node-gyp rebuild at install time.",
    ),
    KIND_SCRIPT_RUNS_JS: (
        "hooks.runs_js",
        Severity.MEDIUM,
        _STRUCTURAL,
        "An install script runs a JavaScript file from the package.",
    ),
    KIND_SCRIPT_RUNS_FILE: (
        "hooks.runs_script",
        Severity.MEDIUM,
        _STRUCTURAL,
        "An install script runs a shell or other script file from the package.",
    ),
    # Code a hook runs but BoomStack did not read is not known to be safe, so it is never quieter
    # than code that was read and found to run at install time.
    KIND_SCRIPT_RUNS_UNREADABLE: (
        "hooks.runs_unreadable",
        Severity.HIGH,
        _STRUCTURAL,
        "An install script runs a file from the package that could not be read or does not look "
        "like a script, so its code may not have been analysed.",
    ),
    KIND_SCRIPT_RUNS_EXTERNAL: (
        "hooks.runs_external",
        Severity.MEDIUM,
        _PATTERN,
        "An install script runs a file that is not in the package (another package's file or a "
        "system path), so its code was not analysed here.",
    ),
    KIND_SCRIPT_NETWORK: (
        "hooks.network_fetch",
        Severity.HIGH,
        _PATTERN,
        "An install script uses a download tool.",
    ),
    KIND_SCRIPT_REMOTE_EXEC: (
        "hooks.remote_exec",
        Severity.CRITICAL,
        _PATTERN,
        "An install script downloads code and runs it straight away.",
    ),
    KIND_SCRIPT_INLINE: (
        "hooks.inline_eval",
        Severity.HIGH,
        _PATTERN,
        "An install script runs inline code (node -e, eval).",
    ),
    KIND_SCRIPT_ENCODED: (
        "hooks.encoded_payload",
        Severity.HIGH,
        _PATTERN,
        "An install script decodes or carries an encoded payload.",
    ),
    KIND_SCRIPT_SENSITIVE_PATH: (
        "hooks.sensitive_path",
        Severity.HIGH,
        _PATTERN,
        "An install script names a credential or shell start-up file.",
    ),
    KIND_SCRIPT_SECRETS: (
        "hooks.reads_secrets",
        Severity.HIGH,
        _PATTERN,
        "An install script reads tokens or dumps the environment.",
    ),
    KIND_SCRIPT_IP: (
        "hooks.ip_literal",
        Severity.MEDIUM,
        _PATTERN,
        "An install script contains a public IP address.",
    ),
}
_MAX_EVIDENCE = 5


class InstallHooksPlugin:
    id = "install-hooks"
    version = "0.1.0"
    mandatory = True
    ecosystems = frozenset({"npm"})
    summary = "Install scripts: what runs when the package is installed"

    def analyse(self, context: AnalysisContext) -> Iterable[PluginFinding]:
        grouped: dict[str, list[Evidence]] = {}
        for observation in context.extraction.observations:
            if observation.kind not in _SIGNALS:
                continue
            # A long script can give hundreds of thousands of observations. Comparing each with
            # all before it, instead of with the few that are shown, would take hours.
            items = grouped.setdefault(observation.kind, [])
            if len(items) >= _MAX_EVIDENCE:
                continue
            evidence = evidence_of(observation)
            if observation.kind in (KIND_SCRIPT_RUNS_JS, KIND_SCRIPT_RUNS_FILE):
                # The location names the file the hook runs, which the rules need; the hook
                # itself goes into the excerpt.
                evidence = Evidence(
                    "file", observation.path, f"{observation.detail}: {observation.excerpt}"
                )
            if evidence not in items:
                items.append(evidence)

        for kind, (signal, severity, confidence, explanation) in _SIGNALS.items():
            if kind in grouped:
                yield make_finding(self, signal, severity, confidence, grouped[kind], explanation)
