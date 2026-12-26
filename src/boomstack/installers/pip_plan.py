"""Let pip work out what it would install, without installing it.

Which versions fit together, and which of them the environment already has, is for pip to decide:
any other answer could differ from what pip does later. ``--dry-run --report`` makes it write its
answer down. PyPI serves the metadata of a wheel beside the wheel, so pip seldom downloads one.

Only wheels are considered. pip has to run a source distribution to learn what it needs, before
anybody could have looked at it. ``installers/pip.py`` also stops pip from doing so in any other
way.

The answer is checked before it is believed. It repeats what the index and the metadata of packages
say, and each entry must be one file on PyPI, with a digest, that is named for its project and
version. A package that a URL names instead is refused.
"""

from __future__ import annotations

import posixpath
import tempfile
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from packaging.requirements import Requirement
from packaging.version import Version

from ..acquisition.integrity import parse_sri, sha256_sri
from ..ecosystems.pypi.environment import PythonEnvironment
from ..ecosystems.pypi.filenames import parse_file_name
from ..ecosystems.pypi.index import MAX_FILE_NAME_LENGTH, PYPI_FILES
from ..ecosystems.pypi.spec import ProjectSpec, canonical_name, is_exact_version, is_valid_name
from ..untrusted import parse_json
from .gate import InstallError
from .pip import INSTALL_OPTIONS, failure, require_pip, run_pip
from .plan import InstallPlan, PlannedPackage

_REPORT = "report.json"
_REPORT_VERSION = "1"
# The report repeats the description of every package; 100 packages have about 5 MB.
_MAX_REPORT_BYTES = 64 * 1024 * 1024
_MAX_URL = 2000
# The library that reads a requirement calls itself for every bracket in it.
_MAX_REQUIREMENT = 5000
# Of all packages together. A tree of 100 has about 2,000.
_MAX_REQUIREMENTS = 50_000
# Every extra that is asked for means reading all requirements of its package once more, so a
# package that asks for thousands of its own could keep this busy for hours.
_MAX_EVALUATIONS = 200_000


def plan_install(
    spec: ProjectSpec,
    python: PythonEnvironment,
    *,
    environ: Mapping[str, str],
    timeout_s: int,
) -> InstallPlan:
    """What ``pip install`` would add to ``python`` for ``spec``.

    Raises ``InstallError`` if pip finds no answer, or one that cannot be installed safely.
    """
    if not is_valid_name(spec.name) or not (spec.version is None or is_exact_version(spec.version)):
        raise InstallError(f"refusing to install an unexpected package: {str(spec)!r}", "usage")
    require_pip(python, environ)
    # pip gets the folder to itself: it writes its answer there, and finds nothing to read.
    with tempfile.TemporaryDirectory(prefix="boomstack-", ignore_cleanup_errors=True) as name:
        folder = Path(name)
        arguments = [
            *INSTALL_OPTIONS,
            "--dry-run",
            "--no-cache-dir",  # answers from earlier runs must not decide
            f"--report={folder / _REPORT}",
            str(spec),
        ]
        completed = run_pip(python, arguments, folder=folder, environ=environ, timeout_s=timeout_s)
        if completed.returncode != 0:
            raise InstallError(
                f"pip found no way to install {spec}: {failure(completed)}. Only wheels are "
                "installed, because pip has to run a source distribution to build it",
                "tool",
            )
        try:
            with (folder / _REPORT).open("rb") as stream:
                raw = stream.read(_MAX_REPORT_BYTES + 1)
        except OSError as exc:
            raise InstallError("pip did not say what it would install", "tool") from exc
    if len(raw) > _MAX_REPORT_BYTES:
        raise InstallError(
            f"pip's plan is larger than {_MAX_REPORT_BYTES // (1024 * 1024)} MB", "tool"
        )
    try:
        return read_report(raw, spec)
    except (ValueError, RecursionError) as exc:
        raise InstallError(f"pip's plan for {spec} cannot be used: {exc}", "tool") from exc


def read_report(raw: bytes, spec: ProjectSpec) -> InstallPlan:
    """Check pip's report. Raises ``ValueError`` if any part of it is not as expected."""
    report = parse_json(raw)
    if not isinstance(report, dict) or report.get("version") != _REPORT_VERSION:
        raise ValueError("it has an unknown format")
    entries, pip = report.get("install"), report.get("pip_version")
    if not isinstance(entries, list) or not isinstance(pip, str) or not is_exact_version(pip):
        raise ValueError("it has an unknown format")

    packages: dict[str, PlannedPackage] = {}
    needs: dict[str, list[Requirement]] = {}
    total = 0
    for entry in entries:
        package, requirements = _read_entry(entry)
        if package.name in packages:
            raise ValueError(f"it lists {package.name} twice")
        packages[package.name] = package
        needs[package.name] = requirements
        total += len(requirements)
        if total > _MAX_REQUIREMENTS:
            raise ValueError("its packages have too many requirements")

    requested = [package for package in packages.values() if package.requested]
    if requested and (
        len(requested) > 1
        or requested[0].name != spec.name
        or not (spec.version is None or Version(spec.version) == Version(requested[0].version))
    ):
        raise ValueError(f"it is for {requested[0].name}=={requested[0].version}")
    kept = _installed_before(spec.name, needs, _environment(report.get("environment")))
    return InstallPlan(tuple(packages.values()), kept, f"pip {pip}")


def _read_entry(entry: Any) -> tuple[PlannedPackage, list[Requirement]]:
    metadata = _table(_table(entry).get("metadata"))
    name, version = metadata.get("name"), metadata.get("version")
    if not isinstance(name, str) or not is_valid_name(name):
        raise ValueError("it has a package without a valid name")
    name = canonical_name(name)
    if not isinstance(version, str) or not is_exact_version(version):
        raise ValueError(f"it has no valid version for {name}")
    requested = entry.get("requested")
    if not isinstance(requested, bool):
        raise ValueError(f"it has a malformed entry for {name}")
    if entry.get("is_direct") is not False:
        raise ValueError(f"{name} would come from a URL that a package names, not from the index")

    download = _table(entry.get("download_info"))
    url = download.get("url")
    file_name = _file_on_pypi(url)
    if file_name is None:
        raise ValueError(f"{name} would not come from {PYPI_FILES}")
    parsed = parse_file_name(file_name, name)
    if parsed is None or parsed.kind != "wheel" or parsed.version != Version(version):
        raise ValueError(f"the file of {name} {version} is not a wheel of that name and version")
    digest = _table(_table(download.get("archive_info")).get("hashes")).get("sha256")
    integrity = sha256_sri(digest) if isinstance(digest, str) else ""
    if not parse_sri(integrity):
        raise ValueError(f"it has no sha256 digest for {name}")
    package = PlannedPackage(name, version, file_name, url, integrity, requested)
    return package, _requirements(name, metadata.get("requires_dist"))


def _table(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, dict) else {}


def _file_on_pypi(url: Any) -> str | None:
    """The name of the file, or None if the URL is anything but a plain one on PyPI's file host."""
    if not isinstance(url, str) or len(url) > _MAX_URL or not url.isprintable():
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if f"{parts.scheme}://{parts.netloc}" != PYPI_FILES or "?" in url or "#" in url:
        return None
    name = posixpath.basename(unquote(parts.path))
    return name if len(name) <= MAX_FILE_NAME_LENGTH else None


def _requirements(name: str, declared: Any) -> list[Requirement]:
    if declared is None:
        return []
    if not isinstance(declared, list):
        raise ValueError(f"it has a malformed entry for {name}")
    requirements = []
    for text in declared:
        if not isinstance(text, str) or len(text) > _MAX_REQUIREMENT:
            raise ValueError(f"{name} has a requirement that cannot be read")
        try:
            requirements.append(Requirement(text))
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"{name} has a requirement that cannot be read") from exc
    return requirements


def _environment(value: Any) -> dict[str, str]:
    environment = _table(value)
    if not environment or not all(isinstance(item, str) for item in environment.values()):
        raise ValueError("it does not describe the Python it is for")
    return dict(environment)


def _installed_before(
    requested: str, needs: Mapping[str, Iterable[Requirement]], environment: dict[str, str]
) -> tuple[str, ...]:
    """What the planned packages need and the plan does not contain.

    pip leaves a package out of its report if the environment has a version that fits. Which ones
    these are can only be told from what the others need, extras included: they are optional
    requirements that another package can ask for.
    """
    kept = set() if requested in needs else {requested}
    extras: dict[str, set[str]] = {name: {""} for name in needs}
    unread = [(name, "") for name in needs]
    evaluations = 0
    while unread:
        name, extra = unread.pop()
        evaluations += len(needs[name])
        if evaluations > _MAX_EVALUATIONS:
            raise ValueError("its packages have too many optional requirements")
        for requirement in needs[name]:
            marker = requirement.marker
            if marker is not None and not marker.evaluate({**environment, "extra": extra}):
                continue
            needed = canonical_name(requirement.name)
            if needed not in needs:
                kept.add(needed)
                continue
            for wanted in requirement.extras:
                if wanted not in extras[needed]:
                    extras[needed].add(wanted)
                    unread.append((needed, wanted))
    return tuple(sorted(kept))
