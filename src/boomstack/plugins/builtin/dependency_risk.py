"""Findings for what a package makes the installer fetch besides itself.

Whoever takes over a package does not have to put anything harmful into it: a new dependency is
enough, and the package itself still looks as before. Most new dependencies are ordinary. In 5,637
releases of 1,259 npm packages (Dec 2026), 3% of the patch releases and 8% of the others had one
that is neither well known nor of the same scope. So that alone never stops an installation, but it
adds to what else is new, such as a missing build record.

34 of these packages have a dependency with nearly the name of a popular package, and none of those
is an imitation as far as is known. Only 5 releases had newly added one. So such a name counts for
much only if it is new.

Every severity here is a placeholder set before any evaluation.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Mapping, Sequence

from ...ecosystems.npm.lockfile import (
    PACKAGE_LOCK,
    SHRINKWRAP,
    LockedPackage,
    alias_target,
    read_lockfile,
    registry_name,
)
from ...features.npm_dependencies import address_kind, without_password
from ...features.package_files import installed_path
from ...features.schema import KIND_DEPENDENCY_ADDRESS, KIND_DEPENDENCY_REPOSITORY
from ...models import ArchiveFile, Dependency, EarlierVersion, Evidence, PluginFinding, Severity
from ..base import (
    HISTORY_NOT_READ,
    AnalysisContext,
    PartialFindings,
    evidence_of,
    make_finding,
)
from .typosquat import find_lookalike, popular_names

_MAX_EVIDENCE = 5
_MAX_SHOWN = 200
# Each is compared with every popular name.
_MAX_NAMES = 500
_FIRST_TWO_RE = re.compile(r"(?:[0-9]{1,128}!)?([0-9]{1,128})(?:\.([0-9]{1,128}))?")

# kind of address -> (signal, severity, explanation)
_ADDRESSES = {
    KIND_DEPENDENCY_ADDRESS: (
        "deps.remote_address",
        Severity.HIGH,
        "Installing the package also installs something from an address on the web instead of the "
        "registry. That code was not analysed here, and it can change at any time.",
    ),
    KIND_DEPENDENCY_REPOSITORY: (
        "deps.repository_address",
        Severity.MEDIUM,
        "Installing the package also installs something from a source repository instead of the "
        "registry. That code was not analysed here.",
    ),
}


class DependencyRiskPlugin:
    id = "dependency-risk"
    version = "0.1.0"
    mandatory = True
    ecosystems = frozenset({"npm", "pypi"})
    summary = "Dependencies: new ones, names that imitate others, and other sources than the index"

    def analyse(self, context: AnalysisContext) -> Iterable[PluginFinding]:
        addresses = _addresses(context)
        found: list[PluginFinding] = []
        problems: list[str] = []
        is_unfinished = False

        for file in _lockfiles(context):
            try:
                locked = read_lockfile(file.text or "")
            except ValueError:
                problems.append(f"{file.path} could not be read")
                is_unfinished = True
                continue
            found += self._lockfile(file.path, locked, context, addresses)
        for kind, (signal, severity, explanation) in _ADDRESSES.items():
            if evidence := addresses[kind]:
                found.append(self._finding(signal, severity, 1.0, evidence, explanation))

        history = context.history
        earlier = history.earlier if history else None
        if history is None:
            problems.append(
                "a local file has no earlier version to compare its dependencies with"
                if context.is_local
                else HISTORY_NOT_READ
            )
        elif earlier and earlier.dependencies is None:
            problems.append(f"what {earlier.version} depends on is not known: {earlier.problem}")

        if any(m.is_before_build for m in context.manifests.packaged):
            problems.append("the build can add dependencies that the file does not name yet")

        unknown = _not_well_known(context)
        if earlier and earlier.dependencies is not None:
            before = {_installed_name(d) for d in earlier.dependencies if d.kind != "extra"}
            unknown = {name: where for name, where in unknown.items() if name not in before}
            found += self._added(unknown, earlier, context)
            found += self._imitations(unknown, context, is_new=True)
        else:
            found += self._imitations(unknown, context, is_new=False)
        if len(unknown) > _MAX_NAMES:
            problems.append(f"only {_MAX_NAMES} of {len(unknown)} names were compared")
            is_unfinished = True

        if problems:
            raise PartialFindings("; ".join(problems), found, decisive=is_unfinished)
        return found

    def _added(
        self, new: Mapping[str, Evidence], earlier: EarlierVersion, context: AnalysisContext
    ) -> Iterator[PluginFinding]:
        scope = _scope(context.identity.name)
        evidence = [e for name, e in new.items() if not scope or _scope(name) != scope]
        if not evidence:
            return
        packages = "a package" if len(evidence) == 1 else f"{len(evidence)} packages"
        is_patch = _first_two(context.identity.version) == _first_two(earlier.version)
        yield self._finding(
            "deps.added",
            Severity.MEDIUM if is_patch else Severity.LOW,
            1.0,
            evidence,
            f"This version installs {packages} that {earlier.version} did not"
            + (", although its number is that of a small correction." if is_patch else "."),
        )

    def _imitations(
        self, names: Mapping[str, Evidence], context: AnalysisContext, *, is_new: bool
    ) -> Iterator[PluginFinding]:
        popular = popular_names(context.identity.ecosystem)
        close, similar = [], []
        for name, evidence in list(names.items())[:_MAX_NAMES]:
            if lookalike := find_lookalike(name.lower(), popular):
                distance, other = lookalike
                excerpt = f"{name[:_MAX_SHOWN]} vs {other}"
                item = Evidence(evidence.kind, evidence.location, excerpt)
                (close if distance < 2 else similar).append(item)
        if not close and not similar:
            return
        severity = Severity.LOW
        if is_new:
            severity = Severity.HIGH if close else Severity.MEDIUM
        yield self._finding(
            "deps.lookalike_name",
            severity,
            0.8,
            [*close, *similar],
            ("This version newly depends" if is_new else "The package depends")
            + " on a package with nearly the name of a popular one.",
        )

    def _lockfile(
        self,
        path: str,
        locked: Sequence[LockedPackage],
        context: AnalysisContext,
        addresses: Mapping[str, list[Evidence]],
    ) -> Iterator[PluginFinding]:
        """Also adds to ``addresses``."""
        declared = {d.name: _installed_name(d) for _, d in _installed(context)}
        replaced: dict[Evidence, None] = {}
        for package in locked:
            line = f"{package.name}: {without_password(package.address)}"[:_MAX_SHOWN]
            evidence = Evidence("file", path, line)
            source = registry_name(package.address, context.identity.registry)
            if source is None:
                kind = address_kind(package.address)
                if kind is not None and evidence not in addresses[kind]:
                    _add(addresses[kind], evidence)
                source = package.says
            wanted = declared.get(package.name) if package.is_direct else None
            if source != package.says or (wanted is not None and source != wanted):
                if source == package.says:
                    evidence = Evidence("file", path, f"{package.name}: {source}"[:_MAX_SHOWN])
                replaced[evidence] = None
        yield self._finding(
            "deps.brings_lockfile",
            Severity.LOW,
            1.0,
            [Evidence("file", path)],
            "The package brings a lockfile. With npm up to version 11, that decides what is "
            "installed for its dependencies, whatever they are said to be.",
        )
        if replaced:
            yield self._finding(
                "deps.lockfile_replaces",
                Severity.HIGH,
                1.0,
                list(replaced),
                "The lockfile in the package installs another package under the name of a "
                "dependency. npm up to version 11 does so without a word.",
            )

    def _finding(
        self,
        signal: str,
        severity: Severity,
        confidence: float,
        evidence: Sequence[Evidence],
        explanation: str,
    ) -> PluginFinding:
        return make_finding(
            self, signal, severity, confidence, evidence[:_MAX_EVIDENCE], explanation
        )


def _add(items: list[Evidence], item: Evidence) -> None:
    if len(items) < _MAX_EVIDENCE:
        items.append(item)


def _addresses(context: AnalysisContext) -> dict[str, list[Evidence]]:
    """By kind. The analysis of the files has found those in every package.json already."""
    found: dict[str, list[Evidence]] = {kind: [] for kind in _ADDRESSES}
    seen = set()
    for observation in context.extraction.observations:
        if observation.kind in found:
            seen.add((observation.kind, observation.detail))
            _add(found[observation.kind], evidence_of(observation))
    for evidence, dependency in _installed(context):
        kind = address_kind(dependency.wanted)
        if kind is None or dependency.kind not in ("required", "optional"):
            continue
        if (kind, dependency.name) not in seen:
            seen.add((kind, dependency.name))
            _add(found[kind], evidence)
    return found


def _installed(context: AnalysisContext) -> Iterator[tuple[Evidence, Dependency]]:
    """What is installed with the package, by the index or the file: nothing makes them agree."""
    listed, packaged = context.manifests.listed, context.manifests.packaged
    for manifest in filter(None, (listed, *packaged)):
        for dependency in manifest.dependencies or ():
            if dependency.kind == "extra":
                continue
            line = f"{dependency.name}: {dependency.wanted}"[:_MAX_SHOWN]
            yield (
                Evidence("metadata" if manifest is listed else "file", manifest.source, line),
                dependency,
            )


def _installed_name(dependency: Dependency) -> str:
    return alias_target(dependency.wanted) or dependency.name


def _not_well_known(context: AnalysisContext) -> dict[str, Evidence]:
    popular = frozenset(popular_names(context.identity.ecosystem))
    found: dict[str, Evidence] = {}
    for evidence, dependency in _installed(context):
        name = _installed_name(dependency)
        if name not in popular:
            found.setdefault(name, evidence)
    return found


def _lockfiles(context: AnalysisContext) -> list[ArchiveFile]:
    if context.identity.package_manager != "npm":
        return []
    listed, root = context.manifests.listed, context.contents.root
    if listed is None:
        names = (SHRINKWRAP,)
    elif listed.brings_lockfile:
        names = (SHRINKWRAP, PACKAGE_LOCK)
    else:
        return []
    places = {f"{root}/{name}".casefold() for name in names}
    return [
        file
        for file in context.contents.files
        if file.kind == "file"
        and "/" in file.path
        and installed_path(root, file.path).casefold() in places
    ]


def _scope(name: str) -> str:
    return name.partition("/")[0] if name.startswith("@") else ""


def _first_two(version: str) -> tuple[int, int] | None:
    match = _FIRST_TWO_RE.match(version)
    return (int(match[1]), int(match[2] or 0)) if match else None
