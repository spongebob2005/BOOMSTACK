"""Compare the files in the folder of a package with those that were scanned.

Bun does not write down what it installed, so only its files tell which package is in a folder. npm
does, but not what became of the files afterwards: it can change them itself, for example with a
patch that a project has for a package. A scan keeps the hash of every file that it read, and the
size of the others, such as images.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from ..models import ArchiveContents
from .conflicts import MAX_PLACE_CHARS, Files, digest, shortened
from .folders import MODULES, as_is, is_folder

# For an archive that was not read to its end: there can be files that nobody knows of.
_NOT_ALL_READ = ""

# On Windows npm writes characters that no name can have there as others, which look like them.
_NAMES_OF_NPM = {0xF000 + ord(character): character for character in "|<>?:"}
_COMMANDS = f"{MODULES}/.bin"


def files_of(contents: ArchiveContents) -> dict[str, str]:
    """What is unpacked into the folder of a package, by path: the sha256 of a file, or its size."""
    found = {}
    for file in contents.files:
        # The first folder is dropped whatever its name is, and a file that is in none is left out.
        path = file.path.partition("/")[2]
        if path and file.kind == "file":  # npm and Bun make no links or pipes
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
        contents = self._contents(path)
        if contents is None:
            return _NOT_ALL_READ in self.files
        return _size(os.path.getsize(file)) in contents or _digest_of(file) in contents

    def _contents(self, path: str) -> frozenset[str] | None:
        return self.files.get(shortened(self.folder + path).casefold())

    def inside(self, name: str) -> Source | None:
        folder = f"{self.folder}{MODULES}/{name}/"
        # As much of it as every path has. ``has`` looks at the whole path of each file.
        prefix = folder[:MAX_PLACE_CHARS].casefold()
        known = _NOT_ALL_READ in self.files or any(path.startswith(prefix) for path in self.files)
        return ScannedFiles(self.files, folder) if known else None


@dataclass(frozen=True, slots=True)
class FilesFromNpm(ScannedFiles):
    """The same, with the changes that npm always makes when it unpacks an archive."""

    def has(self, path: str, file: str) -> bool:
        path = path.translate(_NAMES_OF_NPM)
        if ScannedFiles.has(self, path, file):
            return True
        folder, slash, name = path.rpartition("/")
        if name == ".npmignore" and ScannedFiles.has(self, f"{folder}{slash}.gitignore", file):
            return True
        return _digest_before_npm(file) in (self._contents(path) or ())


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


def _digest_before_npm(file: str) -> str | None:
    """That of a program as it was in the archive. npm ends its first line as Linux needs it."""
    with open(file, "rb") as stream:
        first = stream.readline()
        if not first.startswith(b"#!") or not first.endswith(b"\n") or first.endswith(b"\r\n"):
            return None
        return hashlib.sha256(first[:-1] + b"\r\n" + stream.read()).hexdigest()


def is_from(source: Source, folder: Path) -> bool:
    """Whether all files in ``folder`` belong there. Packages in its ``node_modules`` have to be
    looked at one by one."""
    return all(file is not None and source.has(path, file) for path, file in own_files(folder))


def is_as_npm_unpacks_it(
    source: FilesFromNpm, folder: Path, is_other: Callable[[str], bool]
) -> bool:
    """Whether all files in ``folder`` belong there, also those of packages that came with it.
    ``is_other`` says whether a path in it is that of a package that npm got elsewhere."""

    def is_skipped(path: str) -> bool:
        # npm makes the commands of the packages in there by itself.
        return f"/{path}".endswith(f"/{_COMMANDS}") or is_other(path)

    found = own_files(folder, is_skipped)
    return all(file is not None and source.has(path, file) for path, file in found)


def _is_modules(path: str) -> bool:
    return path == MODULES


def own_files(
    folder: Path, is_skipped: Callable[[str], bool] = _is_modules
) -> Iterator[tuple[str, str | None]]:
    """The files of a package by their path in it. None stands for what is no file, like a link."""
    unread = [""]
    top = as_is(folder)
    while unread:
        inner = unread.pop()
        with os.scandir(os.path.join(top, *inner.split("/"))) as entries:
            for entry in entries:
                path = f"{inner}{entry.name}"
                if is_skipped(path):
                    continue
                found = os.lstat(entry.path)
                if is_folder(found):
                    unread.append(f"{path}/")
                else:
                    yield path, entry.path if entry.is_file(follow_symlinks=False) else None
