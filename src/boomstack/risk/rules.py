"""Deterministic rules: combinations of findings that set a floor on the risk index.

A rule names a pattern that is strong evidence on its own, so its score does not depend on how
many other signals happen to be present. The conditions are here; the scores are placeholders in
configuration (``[risk.rules]``).

| Rule | Fires when |
|---|---|
| install_hook_remote_exec | an install hook downloads and runs code |
| integrity_missing | the registry gave no integrity record that could be checked |
| archive_path_traversal | an archive entry would be written outside the package folder |
| install_hook_runs_obfuscated_js | install-time JavaScript is obfuscated or runs strings as code |
| build_runs_hidden_code | Python code that building the package runs is hidden |
| startup_runs_hidden_code | Python code that runs at every start of Python is hidden |
| build_or_startup_uses_network | code that the build or any start of Python runs uses the network |
| build_names_startup_file | code that the build runs names a file that Python runs at its start |
| install_or_startup_sends_secrets | code that runs by itself has secrets and uses the network |
| import_sends_secrets | Python code does the same as soon as it is imported |
| encoded_eval_same_file | one file carries an encoded payload and runs strings as code |
| integrity_mismatch | the downloaded bytes differ from the registry's record |

Python code counts as hidden if it hides names or text, or if one file carries an encoded payload
and runs strings as code. Either one of the last two alone is ordinary in Python: ``setup.py`` files
run another file to read a version from it, and documentation has encoded examples.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from ..models import PluginFinding

_LINE_SUFFIX_RE = re.compile(r":\d+$")

# What else runs at the installation is an install script of npm, which has rules of its own.
_BUILDS_PYTHON_PACKAGE = frozenset({"hooks.runs_python", "hooks.runs_other_build"})

# Not a single token, which many installers use so that their download is not refused. For these
# signals the secret and the network are in the same file.
_HAS_SECRETS = frozenset(
    {"secrets.credentials", "secrets.all_variables", "secrets.several_services"}
)


@dataclass(frozen=True, slots=True)
class RuleHit:
    rule_id: str
    score: float
    reason: str


def evidence_files(finding: PluginFinding) -> set[str]:
    """Archive paths named by a finding's file evidence, line numbers removed."""
    return {_LINE_SUFFIX_RE.sub("", e.location) for e in finding.evidence if e.kind == "file"}


def _signals(findings: Sequence[PluginFinding]) -> set[str]:
    return {f.signal_id for f in findings if f.signal_id}


def _files_with(findings: Iterable[PluginFinding], wanted) -> set[str]:
    files: set[str] = set()
    for finding in findings:
        if finding.signal_id and wanted(finding.signal_id):
            files |= evidence_files(finding)
    return files


def _some(files: Iterable[str]) -> str:
    return ", ".join(sorted(files)[:3])


def _hidden_python(findings: Sequence[PluginFinding]) -> list[str]:
    hiding = _files_with(findings, lambda s: s in ("obf.identifier_mangling", "obf.byte_string"))
    payload = _files_with(findings, lambda s: s == "obf.base64_payload")
    return sorted(hiding | payload & _files_with(findings, lambda s: s == "code.dynamic_eval"))


def fired_rules(
    findings: Sequence[PluginFinding],
    scores: Mapping[str, float],
    install_time_files: frozenset[str] = frozenset(),
) -> list[RuleHit]:
    signals = _signals(findings)
    hits: list[RuleHit] = []

    def fire(rule_id: str, reason: str) -> None:
        hits.append(RuleHit(rule_id, scores[rule_id], reason))

    if "hooks.remote_exec" in signals:
        fire("install_hook_remote_exec", "an install script downloads code and runs it")
    if "integrity.missing" in signals:
        fire("integrity_missing", "no registry integrity record could be checked")
    if "archive.path_traversal" in signals:
        fire("archive_path_traversal", "an archive entry escapes the package folder")
    if "integrity.mismatch" in signals:
        fire("integrity_mismatch", "the bytes differ from the registry's integrity record")

    # Loading crypto or zlib is ordinary; it is not a sign of hidden code.
    hidden_code = _files_with(
        findings,
        lambda s: (
            (s.startswith("obf.") and s != "obf.crypto_or_compression") or s == "code.dynamic_eval"
        ),
    )
    if "hooks.runs_js" in signals and hidden_code & install_time_files:
        fire(
            "install_hook_runs_obfuscated_js",
            "install-time JavaScript is obfuscated or runs strings as code: "
            + _some(hidden_code & install_time_files),
        )

    is_built = not _BUILDS_PYTHON_PACKAGE.isdisjoint(signals)
    built = [f for f in findings if f.in_script] if is_built else []
    started = [f for f in findings if f.at_start]
    if files := _hidden_python(built):
        fire("build_runs_hidden_code", "building the package runs hidden code: " + _some(files))
    if files := _hidden_python(started):
        fire(
            "startup_runs_hidden_code",
            "hidden code runs whenever Python starts: " + _some(files),
        )
    # Nothing else can tell sending data somewhere from fetching a library to build with.
    if files := _files_with([*built, *started], lambda s: s == "net.outbound"):
        fire(
            "build_or_startup_uses_network",
            "code that runs at the build or whenever Python starts uses the network: "
            + _some(files),
        )
    if files := _files_with(built, lambda s: s == "fs.startup_file"):
        fire(
            "build_names_startup_file",
            "code that runs at the build names a file that Python runs whenever it starts: "
            + _some(files),
        )

    runs_by_itself = [f for f in findings if f.in_script or f.at_start]
    if sending := [f for f in runs_by_itself if f.signal_id in _HAS_SECRETS]:
        places = {_LINE_SUFFIX_RE.sub("", e.location) for f in sending for e in f.evidence}
        fire(
            "install_or_startup_sends_secrets",
            "code that runs by itself has secrets at hand and can use the network: "
            + _some(places),
        )

    # Thieves wait for the import as well, but so do libraries that log in to a service.
    if files := _files_with(findings, lambda s: s == "secrets.at_import"):
        fire(
            "import_sends_secrets",
            "code that runs when it is imported has secrets at hand and can use the network: "
            + _some(files),
        )

    payload_files = _files_with(findings, lambda s: s == "obf.base64_payload")
    eval_files = _files_with(findings, lambda s: s == "code.dynamic_eval")
    if payload_files & eval_files:
        fire(
            "encoded_eval_same_file",
            "a file carries an encoded payload and runs strings as code: "
            + _some(payload_files & eval_files),
        )
    return hits
