"""Findings for what a package's code can do, from the capabilities its extractor recognised.

Each signal has two placeholder severities: one for ordinary code and one for code an install hook
runs. Capabilities that installers routinely need (spawning a build tool, a download, reading the
platform) are raised little or not at all for install-time code, so a legitimate installer such
as a native-binary download is warned about, not blocked; signs of hiding or of contacting a raw
address are raised more. Signals that ordinary libraries show all the time (file system access,
reading the environment) are info only outside install-time code.

For the obfuscation and dynamic-code signals there is one finding per file, so the deterministic
rules can tell whether two signals sit in the same file.
"""

from __future__ import annotations

from collections.abc import Iterable

from ...features.schema import Capability, Observation
from ...models import Evidence, PluginFinding, Severity
from ..base import AnalysisContext, evidence_of, make_finding

# signal -> (capability, severity, severity in install-time code, explanation)
_SIGNALS: dict[str, tuple[Capability, Severity, Severity, str]] = {
    # Command-line tools and build tools start processes all the time; at install time it is
    # still what native-binary installers do, so it is raised one level, not more.
    "exec.child_process": (
        Capability.PROCESS,
        Severity.LOW,
        Severity.MEDIUM,
        "The code can start other programs (child_process).",
    ),
    "net.outbound": (
        Capability.NETWORK,
        Severity.LOW,
        Severity.MEDIUM,
        "The code loads a network module.",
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
        "The code loads a file-system module.",
    ),
    # Tools legitimately name config files such as ".npmrc"; naming one in install-time code is
    # the credential-theft pattern.
    "fs.sensitive_path": (
        Capability.SENSITIVE_PATH,
        Severity.LOW,
        Severity.HIGH,
        "The code names a credential or shell start-up file.",
    ),
    "os.fingerprint": (
        Capability.SYSTEM_INFO,
        Severity.LOW,
        Severity.LOW,
        "The code queries the operating system (os module).",
    ),
    # Bundlers, template engines and polyfills generate code at run time; eval combined with an
    # encoded payload is caught by a rule, and at install time it is raised to high.
    "code.dynamic_eval": (
        Capability.DYNAMIC_CODE,
        Severity.LOW,
        Severity.HIGH,
        "The code runs strings as code (eval, new Function or vm).",
    ),
    # Minifiers shorten names but never produce _0x names, nor letters written as escapes;
    # obfuscators do, so this is high.
    "obf.identifier_mangling": (
        Capability.MANGLED_NAMES,
        Severity.HIGH,
        Severity.CRITICAL,
        "The code uses names that obfuscators produce, such as _0x1a2b or \\u0065val.",
    ),
    "obf.byte_string": (
        Capability.ESCAPED_TEXT,
        Severity.LOW,
        Severity.MEDIUM,
        "The code hides text as \\x byte escapes.",
    ),
    "obf.base64_payload": (
        Capability.ENCODED_PAYLOAD,
        Severity.LOW,
        Severity.HIGH,
        "The code carries a base64-encoded block of text or code.",
    ),
    "obf.crypto_or_compression": (
        Capability.CRYPTO,
        Severity.INFO,
        Severity.LOW,
        "The code loads crypto or compression modules.",
    ),
}
_PER_FILE_FAMILIES = ("code.", "obf.")
_MAX_EVIDENCE = 5
_MAX_FILES_PER_SIGNAL = 25


class CodeBehaviourPlugin:
    id = "code-behaviour"
    version = "0.1.0"
    mandatory = True
    ecosystems = frozenset({"npm"})
    summary = "JavaScript behaviour: processes, network, environment, dynamic code, obfuscation"

    def analyse(self, context: AnalysisContext) -> Iterable[PluginFinding]:
        observations = [o for o in context.extraction.observations if o.capability is not None]
        # Files where an encoded payload and dynamic code meet decide a deterministic rule, so
        # they are never among the files dropped by the per-signal cap.
        encoded = {o.path for o in observations if o.capability == Capability.ENCODED_PAYLOAD}
        dynamic = {o.path for o in observations if o.capability == Capability.DYNAMIC_CODE}
        decisive = encoded & dynamic
        for signal, (capability, severity, script_severity, explanation) in _SIGNALS.items():
            matched = [o for o in observations if o.capability == capability]
            if not matched:
                continue
            # Install-time evidence first: it is what decides the severity.
            matched.sort(key=lambda o: not o.in_script)
            if signal.startswith(_PER_FILE_FAMILIES):
                groups = _by_file(matched)
                groups.sort(
                    key=lambda g: (not any(o.in_script for o in g), g[0].path not in decisive)
                )
                groups = groups[:_MAX_FILES_PER_SIGNAL]
            else:
                groups = [matched]
            for group in groups:
                in_script = any(o.in_script for o in group)
                text = explanation + (" It runs at install time." if in_script else "")
                yield make_finding(
                    self,
                    signal,
                    script_severity if in_script else severity,
                    1.0,
                    _evidence(group),
                    text,
                )
        yield from self._parse_findings(context)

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
