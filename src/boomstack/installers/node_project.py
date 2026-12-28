"""What npm and Bun have in common: the files of a project, and the packages in it.

Projects can come from strangers, and packages say what they like about themselves. So sizes are
bounded, and nothing here is trusted because of the place that it was found in.
"""

from __future__ import annotations

import errno
import os
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from ..acquisition.integrity import parse_sri
from ..ecosystems.npm.spec import is_exact_version, is_valid_name
from ..untrusted import parse_json
from .folders import MODULES
from .gate import InstallError
from .programs import is_inside

MANIFEST = "package.json"

MAX_MANIFEST_BYTES = 16 * 1024 * 1024
# Of a project with workspaces. The largest public ones have about a thousand packages.
_MAX_MANIFESTS = 5_000
_MAX_FOLDERS = 100_000
_NOT_SEARCHED = frozenset({MODULES, ".git"})
_MAX_SHOWN = 200

_DEPENDENCIES = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_URL_RE = re.compile(r"[A-Za-z0-9@/._~%+:-]{1,2000}\.tgz")
_REPOSITORY_RE = re.compile(r"git[+:@]|ssh:|(?:github|gitlab|bitbucket|gist):", re.IGNORECASE)
_FOLDER_RE = re.compile(r"file:|[.~]{0,2}[/\\]|[A-Za-z]:[/\\]", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class Platform:
    """As Node.js calls them: ``win32`` and ``x64``."""

    os: str
    cpu: str


# The files of a project


def require_project(project: Path) -> None:
    # Without a package.json here npm and Bun walk up the folders and install into whichever
    # parent project they find, which is not what the user asked for.
    if not (project / MANIFEST).is_file():
        raise InstallError(
            f"no {MANIFEST} in {project}: run inside a project folder, for example after "
            "`npm init -y`",
            "usage",
        )


def patches_refused() -> InstallError:
    return InstallError(
        "the project has patches for its packages (patchedDependencies). They change files after "
        "the scan, so this is not supported yet",
        "usage",
    )


def read_own(path: Path, limit: int) -> bytes:
    """For a file that the install writes as well. In a project from a stranger a link could lead
    to any file of the person."""
    if path.is_symlink():
        raise InstallError(
            f"{path.name} is a link to another file, which is not supported", "usage"
        )
    return read_file(path, limit)


def open_file(path: Path) -> BinaryIO:
    """Raises ``OSError`` for anything else, such as a pipe: to open one can take forever."""
    if not path.is_file():
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(path))
    return path.open("rb")


def read_file(path: Path, limit: int) -> bytes:
    with open_file(path) as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise InstallError(f"{path.name} is larger than {limit // (1024 * 1024)} MB", "tool")
    return raw


def has_own_folders(manifest: Mapping[str, Any]) -> bool:
    if manifest.get("workspaces"):
        return True
    sections = (manifest.get(section) for section in _DEPENDENCIES)
    return any(
        isinstance(wanted, str) and _FOLDER_RE.match(wanted.strip())
        for section in sections
        if isinstance(section, dict)
        for wanted in section.values()
    )


def other_manifests(project: Path) -> Iterator[Path]:
    """Every ``package.json`` below the project that is not a part of an installed package.

    Which of them count depends on patterns in the first one, so the package manager gets all
    of them. Raises ``InstallError`` if one is a link to a file of somebody else. Without it the
    plan would not be the one for this project, as the install would follow the link.
    """
    count = 0
    top = project.resolve()
    for visited, (parent, folders, files) in enumerate(os.walk(project)):
        if visited >= _MAX_FOLDERS or count > _MAX_MANIFESTS:
            raise InstallError("the project has too many folders to look for workspaces", "tool")
        folders[:] = [name for name in folders if name not in _NOT_SEARCHED]
        path = Path(parent, MANIFEST)
        # npm and Bun pass over a folder whose manifest is, for example, a link that leads nowhere.
        if MANIFEST in files and path.parent != project and path.is_file():
            if not is_inside(path.resolve(), top):
                place = path.relative_to(project).as_posix()
                raise InstallError(
                    f"{shown(place)} is a link to a file outside the project, which is not "
                    "supported",
                    "usage",
                )
            count += 1
            yield path


def workspace_root(project: Path) -> Path | None:
    """The nearest folder above that has workspaces. ``project`` need not be one of them."""
    return next((folder for folder in project.resolve().parents if _has_workspaces(folder)), None)


def _has_workspaces(folder: Path) -> bool:
    try:
        manifest = parse_json(read_file(folder / MANIFEST, MAX_MANIFEST_BYTES))
    except (OSError, ValueError, InstallError):
        return False
    return isinstance(manifest, dict) and bool(manifest.get("workspaces"))


# Packages


def is_inside_project(parts: list[str]) -> bool:
    """For a folder of the project itself, as lockfiles have it on every system."""
    return not any(
        part in ("", ".", "..") or part.lower() == MODULES or "\\" in part or ":" in part
        for part in parts
    )


def is_path(source: Any) -> bool:
    """Whether what a package asks for could be the path of a folder, which need not start like
    one: "a/../../b" is one."""
    if not isinstance(source, str):
        return True
    source = source.strip().lower()
    if source.startswith("npm:"):  # an alias, such as "npm:@team/lib@1"
        return False
    # No version, range or tag has one of these characters.
    return source.startswith(".") or any(character in source for character in "/\\:")


def registry_file(
    name: str, version: Any, url: Any, integrity: Any, registry: str
) -> tuple[str, str, str, str]:
    """The four of them again. Raises ``ValueError`` if a lockfile does not name one file of
    ``registry`` with them: a repository, an address or a folder can have another one tomorrow."""
    if not is_valid_name(name):
        raise ValueError("it has a package without a valid name")
    if not isinstance(version, str) or not is_exact_version(version):
        raise ValueError(f"it has no valid version for {name}")
    if not isinstance(url, str):
        raise ValueError(f"it does not say where {name}@{version} comes from")
    if not url.startswith(f"{registry}/"):
        what = "a source repository" if _REPOSITORY_RE.match(url) else shown(url)
        raise ValueError(f"{name}@{version} would come from {what}, not from {registry}")
    if not _URL_RE.fullmatch(url) or ".." in url:
        raise ValueError(f"the address of {name}@{version} is not that of a package")
    if not isinstance(integrity, str) or not parse_sri(integrity):
        raise ValueError(f"it has no hash for {name}@{version}")
    return name, version, url, integrity


def installed_package(project: Path, place: str) -> tuple[str, str] | None:
    """Name and version in the manifest of a folder. None if it has no valid one."""
    try:
        with open_file(project / place / MANIFEST) as stream:
            manifest = table(parse_json(stream.read(MAX_MANIFEST_BYTES)))
    except (OSError, ValueError):
        return None
    name, version = manifest.get("name"), manifest.get("version")
    return (shown(name), shown(version)) if isinstance(version, str) else None


def installed_version(project: Path, place: str) -> str | None:
    found = installed_package(project, place)
    return found[1] if found else None


def fits(value: str, listed: Any) -> bool:
    """As npm and Bun decide it. ``["!win32"]`` means any but that one."""
    names = [listed] if isinstance(listed, str) else listed
    if not names or not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        return True
    excluded = [name[1:] for name in names if name.startswith("!")]
    if names == ["any"]:
        return True
    return value not in excluded and (value in names or len(excluded) == len(names))


def table(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, dict) else {}


def shown(value: Any) -> str:
    text = str(value)
    return text if len(text) <= _MAX_SHOWN else text[:_MAX_SHOWN] + "..."
