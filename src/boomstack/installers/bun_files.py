"""Compare the files in the folder of a package with those that were scanned.

npm writes down what it installed, and Bun does not. So the only way to know which package is in a
folder is to look at its files. A scan keeps the hash of every file that it read, and the size of
the others, such as images.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from ..models import ArchiveContents
from .conflicts import Files, digest, shortened
from .folders import MODULES, as_is, is_folder

# For an archive that was not read to its end: there can be files that nobody knows of.
_NOT_ALL_READ = ""


def files_of(contents: ArchiveContents) -> dict[str, str]:
    """What Bun puts in the folder of a package, by path: the sha256 of a file, or its size."""
    found = {}
    for file in contents.files:
        # The first folder is dropped whatever its name is, and a file that is in none is left out.
        path = file.path.partition("/")[2]
        if path and file.kind == "file":  # Bun makes no links or pipes
            found[shortened(path)] = digest(file) or _size(file.size)
    if not contents.complete:
        found[_NOT_ALL_READ] = ""
    return found


def _size(count: int) -> str:
    return f"{count} bytes"


class Source(Protocol):
    """Where the files of a folder can come from."""

    def has(self, path: str, file: str) -> bool:
        """Whether ``file`` is the one that belongs at ``path``."""
        ...

    def inside(self, name: str) -> Source | None:
        """The same for a package that came along in ``node_modules``, if there can be one."""
        ...


@dataclass(frozen=True, slots=True)
class ScannedFiles:
    """The archive of a package."""

    files: Mapping[str, frozenset[str]]  # by path without regard to case
    folder: str = ""  # in the archive

    @classmethod
    def of(cls, files: Files) -> ScannedFiles:
        found: dict[str, set[str]] = {}
        for path, content in files.items():
            # Where case makes no difference, one of two such files takes the place of the other.
            found.setdefault(path.casefold(), set()).add(content)
        return cls({path: frozenset(contents) for path, contents in found.items()})

    def has(self, path: str, file: str) -> bool:
        contents = self.files.get(shortened(self.folder + path).casefold())
        if contents is None:
            return _NOT_ALL_READ in self.files
        return _size(os.path.getsize(file)) in contents or _digest_of(file) in contents

    def inside(self, name: str) -> Source | None:
        folder = f"{self.folder}{MODULES}/{name}/"
        prefix = folder.casefold()
        known = _NOT_ALL_READ in self.files or any(path.startswith(prefix) for path in self.files)
        return ScannedFiles(self.files, folder) if known else None


@dataclass(frozen=True, slots=True)
class OwnFiles:
    """A folder of the project, of which Bun makes a copy."""

    folder: Path

    def has(self, path: str, file: str) -> bool:
        own = as_is(self.folder / path)
        return os.path.isfile(own) and _digest_of(own) == _digest_of(file)

    def inside(self, name: str) -> Source | None:
        return OwnFiles(self.folder / MODULES / name)


def _digest_of(file: str) -> str:
    with open(file, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def is_from(source: Source, folder: Path) -> bool:
    """Whether all files in ``folder`` belong there. Packages in its ``node_modules`` have to be
    looked at one by one."""
    return all(file is not None and source.has(path, file) for path, file in own_files(folder))


def own_files(folder: Path) -> Iterator[tuple[str, str | None]]:
    """The files of a package by their path in it. None stands for what is no file, like a link."""
    unread = [""]
    top = as_is(folder)
    while unread:
        inner = unread.pop()
        with os.scandir(os.path.join(top, *inner.split("/"))) as entries:
            for entry in entries:
                path = f"{inner}{entry.name}"
                if path == MODULES:
                    continue
                found = os.lstat(entry.path)
                if is_folder(found):
                    unread.append(f"{path}/")
                else:
                    yield path, entry.path if entry.is_file(follow_symlinks=False) else None
