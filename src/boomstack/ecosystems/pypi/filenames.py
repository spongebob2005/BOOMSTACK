"""What the name of a file on PyPI says about it, read as pip reads it.

pip decides from the file name alone whether a file belongs to a project, which version it is and
where it runs. A name pip ignores must be ignored here too, and one it accepts must not be missed:
otherwise the file that is scanned is not the file that is installed.

One rule of pip is left out: a source file with a name such as ``sympy-0.7.2-py3.2.tar.gz`` is
installed on exactly that Python version. The rule knows no version after 3.9.
"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass
from typing import Literal

from packaging.tags import Tag
from packaging.utils import BuildTag, parse_wheel_filename
from packaging.version import Version

from .spec import canonical_name

# pip compares these exactly: it does not accept ".ZIP".
_SOURCE_EXTENSIONS = frozenset(
    [".zip", ".tar.gz", ".tgz", ".tar", ".tar.bz2", ".tbz"]
    + [".tar.xz", ".txz", ".tlz", ".tar.lz", ".tar.lzma"]
)


@dataclass(frozen=True, slots=True)
class ArchiveType:
    kind: Literal["wheel", "sdist"]
    extension: str  # ".tar.gz"


@dataclass(frozen=True, slots=True)
class FileName:
    kind: Literal["wheel", "sdist"]
    version: Version
    build: BuildTag = ()
    tags: frozenset[Tag] = frozenset()  # where a wheel runs; empty for a source distribution


def archive_type(name: str) -> ArchiveType | None:
    """What a file must be to have this name; None if pip installs no such files."""
    extension = _split_extension(name)[1]
    if extension == ".whl":
        return ArchiveType("wheel", extension)
    return ArchiveType("sdist", extension) if extension in _SOURCE_EXTENSIONS else None


def parse_file_name(name: str, project: str) -> FileName | None:
    """Read a file name; None for a file that pip ignores for ``project``."""
    stem, extension = _split_extension(name)
    # Every failure of the library is a ValueError, a number too long for Python included.
    try:
        if extension == ".whl":
            owner, version, build, tags = parse_wheel_filename(name)
            return FileName("wheel", version, build, tags) if owner == project else None
        # An installer image from the time before wheels.
        if extension not in _SOURCE_EXTENSIONS or (extension == ".zip" and "macosx10" in name):
            return None
        version = _version_text(stem, project)
        return FileName("sdist", Version(version)) if version else None
    except ValueError:
        return None


def _split_extension(name: str) -> tuple[str, str]:
    stem, extension = posixpath.splitext(name)
    if stem.lower().endswith(".tar"):
        return stem[:-4], stem[-4:] + extension
    return stem, extension


def _version_text(stem: str, project: str) -> str | None:
    """What follows the project name. Both can contain dashes, so each dash is tried in turn."""
    for position, character in enumerate(stem):
        if character == "-" and canonical_name(stem[:position]) == project:
            return stem[position + 1 :]
    return None
