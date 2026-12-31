"""Findings for what a package's code can do, from the capabilities its extractor recognised.

Each signal has two placeholder severities: one for ordinary code, and one for code that runs
although nobody asked for it, when the package is installed or whenever Python starts. Capabilities
that installers routinely need (spawning a build tool, a download, reading the platform) are raised
little or not at all for such code, so a legitimate installer such as a native-binary download is
warned about, not blocked; signs of hiding or of contacting a raw address are raised more. Signals
that ordinary libraries show all the time (file system access, reading the environment) are info
only elsewhere.

Code that runs when a package is imported is not raised: that is true of about half of all code.

For the obfuscation and dynamic-code signals there is one finding per file, so the deterministic
rules can tell whether two signals sit in the same file.
"""

from __future__ import annotations

from collections.abc import Iterable

from ...features.schema import (
    KIND_PY_ARCHIVED_CODE,
    KIND_PY_COMPILED,
    KIND_PY_COMPILED_COPY,
    KIND_PY_UNREAD_CODE,
    Capability,
    Observation,
)
from ...models import Evidence, PluginFinding, Severity
from ..base import AnalysisContext, evidence_of, make_finding

# signal -> (capability, severity, severity in code that runs by itself, explanation)
_SIGNALS: dict[str, tuple[Capability, Severity, Severity, str]] = {
    # Command-line tools and build tools start processes all the time; at install time it is
    # still what native-binary installers do, so it is raised one level, not more.
    "exec.child_process": (
        Capability.PROCESS,
        Severity.LOW,
        Severity.MEDIUM,
        "The code can start other programs.",
    ),
    "net.outbound": (
        Capability.NETWORK,
        Severity.LOW,
        Severity.MEDIUM,
        "The code can send or fetch data over the network.",
    ),
    # Large bundles carry addresses for ordinary reasons (DNS defaults, test data); a public
    # address in code that runs at install time is another matter.
    "net.ip_literal": (
        Capability.IP_LITERAL,
        Severity.LOW,
        Severity.HIGH,
        "The code contains a public IP address.",
    ),
    "env.read": (
        Capability.ENVIRONMENT,
        Severity.INFO,
        Severity.LOW,
        "The code reads environment variables.",
    ),
    "fs.access": (
        Capability.FILE_SYSTEM,
        Severity.INFO,
        Severity.INFO,
        "The code can read or change files.",
    ),
    # Tools legitimately name config files such as ".npmrc"; naming one in install-time code is
    # the credential-theft pattern.
    "fs.sensitive_path": (
        Capability.SENSITIVE_PATH,
        Severity.LOW,
        Severity.HIGH,
        "The code names a place with credentials, a start-up file or the settings of an AI "
        "assistant.",
    ),
    # Tools that measure or patch programs write such a file. At a build, a rule decides.
    "fs.startup_file": (
        Capability.STARTUP_FILE,
        Severity.LOW,
        Severity.MEDIUM,
        "The code names a file that Python runs whenever it starts.",
    ),
    "os.fingerprint": (
        Capability.SYSTEM_INFO,
        Severity.LOW,
        Severity.LOW,
        "The code asks what machine or user it runs on.",
    ),
    # Bundlers, template engines and polyfills generate code at run time; eval combined with an
    # encoded payload is caught by a rule, and at install time it is raised to high.
    "code.dynamic_eval": (
        Capability.DYNAMIC_CODE,
        Severity.LOW,
        Severity.HIGH,
        "The code runs strings or stored data as code.",
    ),
    # Ordinary code looks things up by a changing name all the time, but it is also how code hides
    # what it uses.
    "code.dynamic_name": (
        Capability.DYNAMIC_NAME,
        Severity.INFO,
        Severity.LOW,
        "The code loads or looks up something by a name that only shows when it runs.",
    ),
    "code.remote_code": (
        Capability.REMOTE_CODE,
        Severity.HIGH,
        Severity.CRITICAL,
        "The code downloads something and runs it straight away.",
    ),
    # Texts that explain how to install a tool hold such commands too.
    "exec.remote_command": (
        Capability.REMOTE_COMMAND,
        Severity.LOW,
        Severity.HIGH,
        "The code holds a shell command that downloads something and runs it.",
    ),
    # What browsers and workers send each other is data as well, so this alone does not block.
    "code.received_code": (
        Capability.RECEIVED_CODE,
        Severity.HIGH,
        Severity.CRITICAL,
        "The code runs a part of some data as code, such as the answer of a server.",
    ),
    "net.capture_address": (
        Capability.CAPTURE_ADDRESS,
        Severity.HIGH,
        Severity.CRITICAL,
        "The code names an address that collects whatever is sent to it, such as one of "
        "webhook.site or a chat webhook. Stolen data is often sent to one.",
    ),
    "exec.remote_shell": (
        Capability.REMOTE_SHELL,
        Severity.HIGH,
        Severity.CRITICAL,
        "The code can let another computer run commands on this one.",
    ),
    "exec.hidden_command": (
        Capability.HIDDEN_COMMAND,
        Severity.HIGH,
        Severity.CRITICAL,
        "The code holds a PowerShell command that runs without a window or is encoded.",
    ),
    # Minifiers shorten names but never produce _0x names, nor letters written as escapes;
    # obfuscators do, so this is high.
    "obf.identifier_mangling": (
        Capability.MANGLED_NAMES,
        Severity.HIGH,
        Severity.CRITICAL,
        "The code hides the names it uses, or has names that only obfuscators produce.",
    ),
    "obf.byte_string": (
        Capability.ESCAPED_TEXT,
        Severity.LOW,
        Severity.MEDIUM,
        "The code hides text as escapes, such as \\x68.",
    ),
    "obf.base64_payload": (
        Capability.ENCODED_PAYLOAD,
        Severity.LOW,
        Severity.HIGH,
        "The code carries an encoded block of text or code.",
    ),
    "obf.crypto_or_compression": (
        Capability.CRYPTO,
        Severity.INFO,
        Severity.LOW,
        "The code loads crypto or compression modules.",
    ),
}
# What Python code that runs by itself gets instead. Most builds of a source distribution run
# another file of the package to read a version from it, and import the package, with all the
# examples in its documentation. Code that really hides something is caught by rules.
_PYTHON_SEVERITIES: dict[str, Severity] = {
    "code.dynamic_eval": Severity.MEDIUM,
    "obf.base64_payload": Severity.MEDIUM,
    "obf.crypto_or_compression": Severity.INFO,
}
# Python runs these files, but nobody can read them.
_UNREAD_SIGNALS: dict[str, tuple[str, Severity, str]] = {
    KIND_PY_COMPILED: (
        "code.compiled",
        Severity.HIGH,
        "Python runs this compiled file without looking at a source, so its code was not analysed.",
    ),
    KIND_PY_ARCHIVED_CODE: (
        "code.archived",
        Severity.HIGH,
        "Python can load modules from an archive inside the package, and their code was not "
        "analysed.",
    ),
    KIND_PY_COMPILED_COPY: (
        "code.compiled_copy",
        Severity.INFO,
        "The package has compiled files that Python makes again or takes no notice of.",
    ),
    KIND_PY_UNREAD_CODE: (
        "code.not_analysed",
        Severity.LOW,
        "The package has files that can hold code and were not analysed, such as an archive that "
        "the code names or a command in another language.",
    ),
}
# Further capabilities that a signal is about.
_ALSO: dict[str, frozenset[Capability]] = {
    "fs.sensitive_path": frozenset(
        {Capability.CREDENTIALS, Capability.AUTOSTART, Capability.AGENT_SETTINGS}
    ),
}
_PER_FILE_FAMILIES = ("code.", "obf.")
_MAX_EVIDENCE = 5
_MAX_FILES_PER_SIGNAL = 25


class CodeBehaviourPlugin:
    id = "code-behaviour"
    version = "0.1.0"
    mandatory = True
    ecosystems = frozenset({"npm", "pypi"})
    summary = "Code behaviour: processes, network, environment, dynamic code, obfuscation"

    def analyse(self, context: AnalysisContext) -> Iterable[PluginFinding]:
        # What the text of an install script shows is for another plugin to report.
        observations = [
            o
            for o in context.extraction.observations
            if o.capability is not None and not o.kind.startswith("script.")
        ]
        always_shown = _always_shown(observations)
        special = _PYTHON_SEVERITIES if context.identity.ecosystem == "pypi" else {}
        for signal, (capability, severity, own_severity, explanation) in _SIGNALS.items():
            wanted = {capability, *_ALSO.get(signal, ())}
            matched = [o for o in observations if o.capability in wanted]
            if not matched:
                continue
            # What runs by itself first: it is what decides the severity.
            matched.sort(key=lambda o: (not _runs_by_itself(o), not o.at_import))
            if signal.startswith(_PER_FILE_FAMILIES):
                groups = _by_file(matched)
                groups.sort(
                    key=lambda g: (not _runs_by_itself(g[0]), g[0].path not in always_shown)
                )
                groups = [
                    group
                    for at, group in enumerate(groups)
                    if at < _MAX_FILES_PER_SIGNAL or group[0].path in always_shown
                ]
            else:
                groups = [matched]
            for group in groups:
                in_script = any(o.in_script for o in group)
                at_start = any(o.at_start for o in group)
                text = explanation
                if in_script:
                    text += " It runs at install time."
                if at_start:
                    text += " It runs whenever Python starts."
                yield make_finding(
                    self,
                    signal,
                    special.get(signal, own_severity) if in_script or at_start else severity,
                    1.0,
                    _evidence(group),
                    text,
                    in_script=in_script,
                    at_start=at_start,
                )
        yield from self._unread_findings(context)
        yield from self._parse_findings(context)

    def _unread_findings(self, context: AnalysisContext) -> Iterable[PluginFinding]:
        observations = context.extraction.observations
        for kind, (signal, severity, explanation) in _UNREAD_SIGNALS.items():
            if matched := [o for o in observations if o.kind == kind]:
                yield make_finding(self, signal, severity, 1.0, _evidence(matched), explanation)
        if unread := context.extraction.unread_encodings:
            yield make_finding(
                self,
                "code.unread_encoding",
                Severity.HIGH,
                1.0,
                [Evidence("file", p) for p in unread[:_MAX_EVIDENCE]],
                f"{len(unread)} file(s) name an encoding that is not read here, so the code that "
                "runs may not be the code that was analysed.",
            )

    def _parse_findings(self, context: AnalysisContext) -> Iterable[PluginFinding]:
        extraction = context.extraction
        if extraction.regex_only:
            yield make_finding(
                self,
                "code.unparseable",
                Severity.LOW,
                1.0,
                [Evidence("file", p) for p in extraction.regex_only[:_MAX_EVIDENCE]],
                f"{len(extraction.regex_only)} file(s) were too large or could not be parsed; "
                "they got a pattern search only, which is less precise.",
            )
        if extraction.parse_errors:
            yield make_finding(
                self,
                "code.parse_errors",
                Severity.INFO,
                1.0,
                [Evidence("file", p) for p in extraction.parse_errors[:_MAX_EVIDENCE]],
                f"{len(extraction.parse_errors)} file(s) have syntax that the parser could not "
                "follow; they got a pattern search as well, which is less precise.",
            )


def _always_shown(observations: list[Observation]) -> set[str]:
    """Files where an encoded payload meets code that runs strings, one for each way it can run.

    That decides a deterministic rule, which has to get the same file for both signals however many
    others show one of them.
    """
    shown = set()
    for runs in (_is_any, _is_in_script, _is_at_start):
        files = [
            {o.path for o in observations if o.capability is capability and runs(o)}
            for capability in (Capability.ENCODED_PAYLOAD, Capability.DYNAMIC_CODE)
        ]
        if both := files[0] & files[1]:
            shown.add(min(both))
    return shown


def _is_any(observation: Observation) -> bool:
    return True


def _is_in_script(observation: Observation) -> bool:
    return observation.in_script


def _is_at_start(observation: Observation) -> bool:
    return observation.at_start


def _runs_by_itself(observation: Observation) -> bool:
    return observation.in_script or observation.at_start


def _by_file(observations: list[Observation]) -> list[list[Observation]]:
    groups: dict[str, list[Observation]] = {}
    for o in observations:
        groups.setdefault(o.path, []).append(o)
    return list(groups.values())


def _evidence(observations: list[Observation]) -> list[Evidence]:
    evidence: list[Evidence] = []
    for o in observations:
        item = evidence_of(o)
        if item not in evidence:
            evidence.append(item)
        if len(evidence) == _MAX_EVIDENCE:
            break
    return evidence
