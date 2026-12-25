"""Find the files of a package the way Python and pip do once it is unpacked.

Paths here are where pip puts a file, relative to the folder for modules (a wheel) or to the folder
it builds in (a source distribution). Every archive entry that ends up at a path is kept, because
which copy an installer keeps is not something a scanner should bet on, and paths that differ only
in case count as one, as on Windows and macOS.

An import is looked up in every folder it can come from, not only in the first in which Python
would find it, as the order depends on the machine.
"""

from __future__ import annotations

import posixpath
import re
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from ..models import ArchiveFile

SOURCE_SUFFIXES = (".py", ".pyw")
COMPILED_SUFFIXES = (".pyc", ".pyo")
_LOADED_SUFFIXES = (".so", ".pyd", ".pyc")
_CACHE_FOLDER = "__pycache__"
_MAX_LINKS = 40  # as many as Linux follows for one path
# A name that this many files have says nothing about which of them is meant.
_MAX_MATCHES = 20
_ABSOLUTE_RE = re.compile(r"[/~]|[A-Za-z]:/")


@dataclass(frozen=True, slots=True)
class Module:
    """What loading a dotted name runs."""

    runs: tuple[str, ...] = ()  # also the packages it is in
    files: tuple[str, ...] = ()  # the module itself; more than one if they compete
    rest: tuple[str, ...] = ()  # the parts that are not modules any more, but something in one


@dataclass(frozen=True, slots=True)
class Compiled:
    """A file of compiled Python, which nobody can read."""

    path: str
    source: str  # the file it was made from, if the package has it
    in_cache: bool  # the folder where Python looks for the compiled form of a source


class PythonFiles:
    """The files of one package by installed path. All paths that are given out can be looked up
    again, and links are followed."""

    def __init__(
        self, entries: Iterable[ArchiveFile], installed_path: Callable[[str], str]
    ) -> None:
        self._copies: dict[str, list[ArchiveFile]] = {}
        self._spelling: dict[str, str] = {}  # the first one, by path without upper case
        self._entries: dict[str, str] = {}  # the path of the first one in the archive
        self._links: dict[str, str] = {}  # with the path they lead to
        self._folders: set[str] = {""}
        self._modules: dict[tuple[str, str], list[str]] = {}  # by folder and name
        self._module_folders: dict[str, set[str]] = {}  # by name: the folders that have one
        self._by_name: dict[str, list[str]] = {}
        self.compiled: list[Compiled] = []
        for entry in entries:
            if entry.kind not in ("file", "symlink", "hardlink"):
                continue
            path = installed_path(entry.path)
            folded = path.casefold()
            self._entries.setdefault(folded, entry.path)
            if entry.kind == "file":
                self._copies.setdefault(folded, []).append(entry)
            else:
                target = entry.link_target.replace("\\", "/")
                if entry.kind == "hardlink":  # it names another entry of the archive
                    target = installed_path(posixpath.normpath(target))
                else:
                    target = posixpath.join(posixpath.dirname(path), target)
                self._links[folded] = target
            if self._spelling.setdefault(folded, path) == path:
                self._by_name.setdefault(posixpath.basename(folded), []).append(path)
        for folded, path in self._spelling.items():
            self._add_folders(folded)
            self._add_module(path, folded)
        self._linked_sources = {
            self.spelled(path)
            for path in self._links
            if path.endswith(SOURCE_SUFFIXES) and self.spelled(path)
        }

    def _add_folders(self, folded: str) -> None:
        folder = posixpath.dirname(folded)
        while folder not in self._folders:
            self._folders.add(folder)
            folder, name = posixpath.split(folder)
            self._module_folders.setdefault(name, set()).add(folder)

    def _add_module(self, path: str, folded: str) -> None:
        folder, name = posixpath.split(folded)
        module, _, suffix = name.rpartition(".")
        suffix = f".{suffix}"
        if suffix not in SOURCE_SUFFIXES:
            # "helper.cpython-312-x86_64-linux-gnu.so" is the module "helper".
            module = name.partition(".")[0]
        if suffix in COMPILED_SUFFIXES:
            in_cache = posixpath.basename(folder) == _CACHE_FOLDER
            folder = posixpath.dirname(folder) if in_cache else folder
            sources = (
                self._spelling.get(posixpath.join(folder, f"{module}{source}"), "")
                for source in SOURCE_SUFFIXES
            )
            source = next(filter(None, sources), "")
            self.compiled.append(Compiled(path, source, in_cache))
            if in_cache and not source:
                return  # Python only looks there for a module of which it has found the source
        if suffix in (*SOURCE_SUFFIXES, *_LOADED_SUFFIXES):
            self._modules.setdefault((folder, module), []).append(path)
            self._module_folders.setdefault(module, set()).add(folder)

    # Files

    def in_archive(self, path: str) -> str:
        """What the archive calls the file or link, which is how a finding names it."""
        return self._entries.get(path.casefold(), path)

    def archived(self, path: str) -> list[ArchiveFile]:
        """The files with this path in the archive."""
        return [copy for copies in self._copies.values() for copy in copies if copy.path == path]

    def paths(self) -> list[str]:
        return list(self._spelling.values())

    def real_path(self, path: str) -> str | None:
        """The path behind any links in it, or None if that is outside of the package."""
        if not self._links:
            return path
        pending = path.split("/")[::-1]
        done: list[str] = []
        links = 0
        while pending:
            part = pending.pop()
            if part in ("", "."):
                continue
            if part == "..":
                if not done:
                    return None
                done.pop()
                continue
            target = self._links.get("/".join([*done, part]).casefold())
            if target is None:
                done.append(part)
                continue
            links += 1
            if links > _MAX_LINKS or _ABSOLUTE_RE.match(target):
                return None
            done.clear()
            pending += target.split("/")[::-1]
        return "/".join(done)

    def spelled(self, path: str) -> str | None:
        """The path of a file as this object writes it, with links followed, if there is one."""
        real = self.real_path(path)
        if real is None or real.casefold() not in self._copies:
            return None
        return self._spelling[real.casefold()]

    def existing(self, folders: Iterable[str]) -> list[str]:
        """Those of the folders that the package has, as it writes them."""
        found = {}
        for folder in folders:
            real = self.real_path(folder)
            if real is not None and real.casefold() in self._folders:
                found[real.casefold()] = real
        return list(found.values())

    def is_source(self, path: str) -> bool:
        """Whether Python loads the file as source code, under its own name or that of a link."""
        return path.lower().endswith(SOURCE_SUFFIXES) or path in self._linked_sources

    def copies(self, path: str) -> list[ArchiveFile]:
        real = self.real_path(path)
        return [] if real is None else self._copies.get(real.casefold(), [])

    def named(self, path: str, folder: str) -> list[str]:
        """The files that a path in the code of a file in ``folder`` can mean.

        The code may have worked out the first part of it, so if there is no such file from where
        it is, any whose path ends like this will do.
        """
        path = path.replace("\\", "/")
        if _ABSOLUTE_RE.match(path):
            return []
        found = []
        for start in dict.fromkeys(("", folder)):
            joined = posixpath.normpath(posixpath.join(start, path))
            if spelled := self.spelled(joined):
                found.append(spelled)
        if found or not ("/" in path or "." in path):
            return list(dict.fromkeys(found))
        end = re.sub(r"^(?:\.\.?/)+", "", posixpath.normpath(path)).casefold()
        ending = [
            candidate
            for candidate in self._by_name.get(posixpath.basename(end), ())
            if f"/{candidate}".casefold().endswith(f"/{end}")
        ]
        if len(ending) > _MAX_MATCHES:
            return []
        return list(dict.fromkeys(filter(None, map(self.spelled, ending))))

    # Modules

    def module(self, folder: str, parts: Iterable[str]) -> Module | None:
        """What Python loads for a dotted name if it looks in ``folder``."""
        parts = tuple(parts)
        runs: list[str] = []
        files: list[str] = []
        is_found = False
        for at, part in enumerate(parts):
            real = self.real_path(folder)
            if real is None:
                break
            here = self._files_of(real, part)
            inside = self.real_path(posixpath.join(real, part))
            is_folder = inside is not None and inside.casefold() in self._folders
            if not (here or is_folder):
                return Module(tuple(runs), tuple(files), parts[at:]) if is_found else None
            is_found = True
            files = list(here)
            if is_folder:
                files += self._files_of(inside, "__init__")
            runs += files
            if not is_folder:
                return Module(tuple(runs), tuple(files), parts[at + 1 :])
            folder = inside
        return Module(tuple(runs), tuple(files)) if is_found else None

    def _files_of(self, folder: str, module: str) -> list[str]:
        found = self._modules.get((folder.casefold(), module.casefold()), [])
        return [self.spelled(path) or path for path in found]

    def find_module(
        self,
        parts: tuple[str, ...],
        folders: Iterable[str],
        *,
        anywhere: bool = False,
        in_packages: bool = False,
    ) -> list[Module]:
        """What an import can load: from each of ``folders`` or, if none of them has it, from any
        folder that is not a package itself.

        Code can change where Python looks. With ``anywhere``, a module is taken from every folder
        that has one, and with ``in_packages`` from any if there is none in ``folders``.
        """
        modules = [self.module(folder, parts) for folder in dict.fromkeys(folders)]
        found = [module for module in modules if module]
        if (found and not anywhere) or parts[0] in sys.stdlib_module_names:
            return found
        for folder in sorted(self._module_folders.get(parts[0].casefold(), ())):
            is_package = (folder, "__init__") in self._modules
            if is_package and not (anywhere or in_packages):
                continue
            if module := self.module(folder, parts):
                found.append(module)
        return list(dict.fromkeys(found))
