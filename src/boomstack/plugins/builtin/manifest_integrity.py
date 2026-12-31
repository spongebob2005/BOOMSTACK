"""Findings for a package that does not agree with the index, or with its own list of files.

The index's entry for a version and the manifest in the file are separate documents, and a
publisher can make them differ. Installers take a part of what they do from each, and websites and
other tools show one of them, so whoever looks at a single one can miss what is installed or run.
The translation into the same form is the ecosystem's; what tools rewrite when they publish is no
difference by then. None was left in about 1,450 npm packages and 436 wheels in Dec 2026.

Some packages also have a list of their files with a hash of each. Of 3,937 wheels of 1,524 projects
on PyPI in Dec 2026, 4 did not fit it; of the 451 largest, only the names were compared.

A file from this computer has no entry in an index. It is only checked against itself: for more than
one manifest, and for its list of files. Every severity here is a placeholder set before any
evaluation.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence

from ...models import Dependency, Evidence, FileList, Manifest, PluginFinding, Severity
from ..base import AnalysisContext, PartialFindings, SkipPlugin, make_finding

_MAX_EVIDENCE = 5
_MAX_SHOWN = 80  # of each side, so that a long one does not push the other out of the excerpt
_ABSENT = "not there"

# What was compared -> (signal, severity, explanation)
_DEPENDENCIES = (
    "manifest.dependencies_differ",
    Severity.HIGH,
    "The index and the manifest in the file name different dependencies. Installers go by the "
    "index, or by the file once the package is installed, so more can be installed than either one "
    "shows.",
)
_SCRIPTS = (
    "manifest.scripts_differ",
    Severity.HIGH,
    "The index and the manifest in the file name different install scripts. Which ones run depends "
    "on the installer, and whoever reads only one of the two does not see the others.",
)
_COMMANDS = (
    "manifest.commands_differ",
    Severity.MEDIUM,
    "The index and the manifest in the file name different commands. Installers create those that "
    "the index names.",
)

# The field of ``FileList`` -> (signal, what the excerpt says, explanation)
_FILES = {
    "altered": (
        "manifest.files_altered",
        "other contents than in the list",
        "The list of files in the package has another hash for {}, as if the package had been "
        "changed after it was built. Installers do not compare them.",
    ),
    "unlisted": (
        "manifest.files_unlisted",
        "not in the list with a hash",
        "The list of files in the package does not name {} with a hash, as if more had been added "
        "after the package was built. Installers put all of it in place.",
    ),
    "missing": (
        "manifest.files_missing",
        "listed, but not in the package",
        "The list of files in the package names {} that it does not have. pip deletes everything "
        "that the list names when it removes or updates the package, also files of other packages.",
    ),
}


class ManifestIntegrityPlugin:
    id = "manifest-integrity"
    version = "0.1.0"
    mandatory = True
    ecosystems = frozenset({"npm", "pypi"})
    summary = "Manifest: whether the package agrees with the index and with its own list of files"

    def analyse(self, context: AnalysisContext) -> Iterable[PluginFinding]:
        listed, packaged = context.manifests.listed, context.manifests.packaged
        found = [*self._files(context.contents.file_list), *self._among_copies(packaged)]
        problem = ""
        if not packaged:
            problem = "no manifest in the file could be read"
        elif listed is None and context.identity.registry:
            problem = "what the index says about this version was not read"
        if problem and found:
            raise PartialFindings(problem, found, decisive=True)
        if problem:
            raise SkipPlugin(problem)
        yield from found
        if listed is not None:
            yield from self._against_index(listed, packaged)

    def _files(self, files: FileList | None) -> Iterator[PluginFinding]:
        for field, (signal, excerpt, explanation) in _FILES.items():
            paths = getattr(files, field) if files else ()
            if not paths:
                continue
            yield make_finding(
                self,
                signal,
                Severity.HIGH,
                1.0,
                [Evidence("file", path, excerpt) for path in paths[:_MAX_EVIDENCE]],
                explanation.format("one file" if len(paths) == 1 else f"{len(paths)} files"),
            )

    def _among_copies(self, packaged: Sequence[Manifest]) -> Iterator[PluginFinding]:
        evidence = [
            line
            for one, other in zip(packaged, packaged[1:], strict=False)
            for line in _between_copies(one, other)
        ]
        if evidence:
            yield make_finding(
                self,
                "manifest.copies_differ",
                Severity.HIGH,
                1.0,
                evidence[:_MAX_EVIDENCE],
                "The file describes the package more than once, in ways that do not agree. "
                "Tools differ in which one they read.",
            )

    def _against_index(
        self, listed: Manifest, packaged: Sequence[Manifest]
    ) -> Iterator[PluginFinding]:
        for (signal, severity, explanation), field in (
            (_DEPENDENCIES, "dependencies"),
            (_SCRIPTS, "install_scripts"),
            (_COMMANDS, "commands"),
        ):
            # Several copies can differ from the index in the same way.
            evidence = dict.fromkeys(
                line for manifest in packaged for line in _against(listed, manifest, field)
            )
            if evidence:
                yield make_finding(
                    self,
                    signal,
                    severity,
                    1.0,
                    list(evidence)[:_MAX_EVIDENCE],
                    explanation,
                    in_script=field == "install_scripts",
                )

        hashes = {manifest.source: manifest.sha256 for manifest in packaged if manifest.sha256}
        if listed.sha256 and (other := {s: h for s, h in hashes.items() if h != listed.sha256}):
            yield make_finding(
                self,
                "manifest.metadata_differs",
                Severity.HIGH,
                1.0,
                [
                    Evidence("file", source, f"sha256 {found}; index: {listed.sha256}")
                    for source, found in list(other.items())[:_MAX_EVIDENCE]
                ],
                "The index has a separate copy of the metadata, and the metadata in the file is "
                "another one. Installers read the copy to find out what else to install, so more "
                "can be installed than the file shows.",
            )


def _against(listed: Manifest, manifest: Manifest, field: str) -> Iterator[Evidence]:
    for name, (ours, theirs) in _differences(listed, manifest, field):
        location = f"{listed.source}.{field}.{_cut(name)}"
        yield Evidence("metadata", location, f"index: {ours}; {manifest.source}: {theirs}")


def _between_copies(one: Manifest, other: Manifest) -> Iterator[Evidence]:
    for field in ("name", "version"):
        ours, theirs = getattr(one, field), getattr(other, field)
        if ours != theirs:
            both = f"{field} {_short(theirs)}; {one.source}: {_short(ours)}"
            yield Evidence("file", other.source, both)
    for field in ("dependencies", "install_scripts", "commands"):
        for name, (ours, theirs) in _differences(one, other, field):
            both = f"{field}.{_cut(name)}: {theirs}; {one.source}: {ours}"
            yield Evidence("file", other.source, both)


def _differences(one: Manifest, other: Manifest, field: str) -> Iterator[tuple[str, tuple]]:
    """Each name that the two do not have in common with the same value, and both values.

    A document of a kind that does not say anything about it is not compared.
    """
    ours, theirs = _by_name(getattr(one, field)), _by_name(getattr(other, field))
    if ours is None or theirs is None:
        return
    for name in dict.fromkeys((*ours, *theirs)):
        if ours.get(name) != theirs.get(name):
            yield name, (_short(ours.get(name)), _short(theirs.get(name)))


def _by_name(
    value: Mapping[str, str] | tuple[Dependency, ...] | None,
) -> Mapping[str, str] | None:
    if value is None or isinstance(value, Mapping):
        return value
    # One name can stand for several entries: as a dependency and a peer, or for each system.
    named: dict[str, list[str]] = {}
    for item in value:
        kind = "" if item.kind == "required" else f" ({item.kind})"
        named.setdefault(item.name, []).append(item.wanted + kind)
    return {name: ", ".join(entries) for name, entries in named.items()}


def _short(value: str | None) -> str:
    return _ABSENT if value is None else repr(_cut(value))


def _cut(value: str) -> str:
    return value if len(value) <= _MAX_SHOWN else value[: _MAX_SHOWN - 3] + "..."
