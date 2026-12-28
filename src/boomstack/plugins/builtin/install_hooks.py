"""Findings for what installing a package does by itself: what it runs, and what it sets up.

Install scripts are where most malicious npm packages act: MalPacDetector (Wang et al., IEEE TIFS
2025, Fig. 6) reports that install-script features are close to zero for benign packages. In
Python, a source distribution runs code when it is built, which is ordinary, but a file of the
package can also make every later start of Python run code, or take the place of something that
belongs to another package. Every severity here is a placeholder set before any evaluation.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator

from ...features.schema import (
    KIND_DEPENDENCY_ADDRESS,
    KIND_DEPENDENCY_REPOSITORY,
    KIND_HOOK,
    KIND_IMPLICIT_GYP,
    KIND_PY_AT_START,
    KIND_PY_BUILD_DOWNLOAD,
    KIND_PY_HIDDEN_FILE,
    KIND_PY_LOADED_BY,
    KIND_PY_OTHER_BUILD,
    KIND_PY_REPLACES,
    KIND_PY_REPOSITORY,
    KIND_SCRIPT_ENCODED,
    KIND_SCRIPT_INLINE,
    KIND_SCRIPT_IP,
    KIND_SCRIPT_NETWORK,
    KIND_SCRIPT_REMOTE_EXEC,
    KIND_SCRIPT_RUNS_EXTERNAL,
    KIND_SCRIPT_RUNS_FILE,
    KIND_SCRIPT_RUNS_JS,
    KIND_SCRIPT_RUNS_NATIVE,
    KIND_SCRIPT_RUNS_PYTHON,
    KIND_SCRIPT_RUNS_UNREADABLE,
    KIND_SCRIPT_SECRETS,
    KIND_SCRIPT_SENSITIVE_PATH,
    Observation,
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
    # Nearly every source distribution has a setup.py. What it does is judged as code.
    KIND_SCRIPT_RUNS_PYTHON: (
        "hooks.runs_python",
        Severity.INFO,
        _STRUCTURAL,
        "Building the package, which pip does before it installs it, runs Python code from it.",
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
        "Installing the package runs a file from it that could not be read or followed, so its "
        "code may not have been analysed.",
    ),
    # Every package with extension modules has some, so this is not a sign of hiding.
    KIND_SCRIPT_RUNS_NATIVE: (
        "hooks.runs_native",
        Severity.MEDIUM,
        _STRUCTURAL,
        "Installing the package loads machine code from it, which was not analysed.",
    ),
    KIND_SCRIPT_RUNS_EXTERNAL: (
        "hooks.runs_external",
        Severity.MEDIUM,
        _PATTERN,
        "An install script runs code that is not in the package (another package's file or a "
        "system path), or does not say plainly what it runs. That code was not analysed here.",
    ),
    # Every package with parts in C or Rust has one, as with node-gyp for npm.
    KIND_PY_OTHER_BUILD: (
        "hooks.runs_other_build",
        Severity.LOW,
        _STRUCTURAL,
        "Building the package uses a tool that runs files of its own kind, such as CMake, Meson "
        "or Cargo, or a tool that is not known here. What these files do was not analysed.",
    ),
    KIND_PY_BUILD_DOWNLOAD: (
        "hooks.downloads_requirement",
        Severity.HIGH,
        _STRUCTURAL,
        "Building the package installs something from an address of its own instead of the package "
        "index, and runs it. That code was not analysed here.",
    ),
    KIND_PY_REPOSITORY: (
        "hooks.repository_settings",
        Severity.HIGH,
        _STRUCTURAL,
        "The package brings the settings of a repository. Tools that build packages call git and "
        "similar programs, which then run any command that such settings name.",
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
    KIND_DEPENDENCY_ADDRESS: (
        "deps.remote_address",
        Severity.HIGH,
        _STRUCTURAL,
        "Installing the package also installs something from an address on the web instead of the "
        "registry. That code was not analysed here, and it can change at any time.",
    ),
    KIND_DEPENDENCY_REPOSITORY: (
        "deps.repository_address",
        Severity.MEDIUM,
        _STRUCTURAL,
        "Installing the package also installs something from a source repository instead of the "
        "registry. That code was not analysed here.",
    ),
    KIND_PY_REPLACES: (
        "files.replaces_other",
        Severity.HIGH,
        _STRUCTURAL,
        "Installing the package puts a file in the place of something that belongs to another "
        "package or to Python itself.",
    ),
    KIND_PY_HIDDEN_FILE: (
        "files.hidden",
        Severity.HIGH,
        _STRUCTURAL,
        "On Windows, the name of a file attaches it to another one, where no listing shows it.",
    ),
    KIND_PY_LOADED_BY: (
        "startup.tool_plugin",
        Severity.INFO,
        _STRUCTURAL,
        "Another program, such as pytest or setuptools, loads code of the package whenever it "
        "runs, without being told to.",
    ),
}
# The same for what runs whenever Python starts.
_START_SIGNALS: dict[str, tuple[str, Severity, float, str]] = {
    KIND_PY_AT_START: (
        "startup.runs_code",
        Severity.MEDIUM,
        _STRUCTURAL,
        "The package makes Python run code every time it starts, whether or not anything uses the "
        "package.",
    ),
    KIND_SCRIPT_RUNS_UNREADABLE: (
        "startup.runs_unreadable",
        Severity.HIGH,
        _STRUCTURAL,
        "Code that runs every time Python starts uses a file that could not be read or followed, "
        "so what it does may not have been analysed.",
    ),
    KIND_SCRIPT_RUNS_NATIVE: (
        "startup.runs_native",
        Severity.MEDIUM,
        _STRUCTURAL,
        "Code that runs every time Python starts loads machine code, which was not analysed.",
    ),
}
# Test data is often like this. A build could still move the file to where it counts.
_START_FILE_ELSEWHERE: tuple[str, Severity, float, str] = (
    "startup.unused_file",
    Severity.INFO,
    _STRUCTURAL,
    "The package has a start-up file for Python in a folder where Python does not look for one.",
)
# For these, the excerpt also says what runs or loads the file, or what it takes the place of.
_DETAIL_KINDS = frozenset(
    {
        KIND_SCRIPT_RUNS_JS,
        KIND_SCRIPT_RUNS_PYTHON,
        KIND_SCRIPT_RUNS_FILE,
        KIND_PY_REPLACES,
        KIND_PY_LOADED_BY,
    }
)
_MAX_EVIDENCE = 5


class InstallHooksPlugin:
    id = "install-hooks"
    version = "0.1.0"
    mandatory = True
    ecosystems = frozenset({"npm", "pypi"})
    summary = "Installation: what runs by itself, then or later, and what is put in place"

    def analyse(self, context: AnalysisContext) -> Iterable[PluginFinding]:
        grouped: dict[tuple[str, Severity, float, str], list[Evidence]] = {}
        for observation in context.extraction.observations:
            for signal in _signals_of(observation):
                # A long script can give hundreds of thousands of observations. Comparing each with
                # all before it, instead of with the few that are shown, would take hours.
                items = grouped.setdefault(signal, [])
                if len(items) >= _MAX_EVIDENCE:
                    continue
                evidence = _evidence(observation)
                if evidence not in items:
                    items.append(evidence)

        for signal in (*_SIGNALS.values(), *_START_SIGNALS.values(), _START_FILE_ELSEWHERE):
            if signal in grouped:
                signal_id, severity, confidence, explanation = signal
                yield make_finding(
                    self,
                    signal_id,
                    severity,
                    confidence,
                    grouped[signal],
                    explanation,
                    in_script=signal_id.startswith("hooks."),
                    at_start=signal in _START_SIGNALS.values(),
                )


def _signals_of(observation: Observation) -> Iterator[tuple[str, Severity, float, str]]:
    """Code can run both at the installation and whenever Python starts."""
    kind = observation.kind
    if observation.at_start and kind in _START_SIGNALS:
        yield _START_SIGNALS[kind]
    elif kind == KIND_PY_AT_START:
        yield _START_FILE_ELSEWHERE
    if kind in _SIGNALS and (observation.in_script or not observation.at_start):
        yield _SIGNALS[kind]


def _evidence(observation: Observation) -> Evidence:
    if observation.kind not in _DETAIL_KINDS:
        return evidence_of(observation)
    excerpt = ": ".join(filter(None, (observation.detail, observation.excerpt)))
    return Evidence("file", observation.path, excerpt)
