"""Find the files of a package that loading a module can run.

A specifier need not be a path. Node looks it up in the "exports" and "imports" of a package.json,
where a package can also name its own files, and ``import`` reads what it is given as a URL. A
scan that knows only paths does not see which code a loader leads to.

More than one file can be the answer, and all of them are returned: an option of node can select
any condition in "exports", and a path that ``require`` and ``import`` read differently counts both
ways. Files outside the package, such as those of its dependencies, are not looked for.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator, Mapping, Set
from typing import Any

from ..deadline import NO_DEADLINE, Deadline
from .js_ast import is_relative_specifier
from .package_files import NODE_BUILTINS, PackageFiles
from .urls import url_path

# The condition under which a package lists its type declarations, which are not run.
TYPES_CONDITION = "types"
_ABSOLUTE_RE = re.compile(r"[/\\]|[A-Za-z]:[/\\]|file:", re.IGNORECASE)
# Longer than any target that a package needs. The text for a "*" is put into a target as often as
# the target has one, so a few megabytes could become terabytes.
_MAX_TARGET = 4096


class ModuleLoading:
    """Looks up specifiers among the files of one package."""

    def __init__(self, files: PackageFiles, deadline: Deadline = NO_DEADLINE) -> None:
        self.files = files
        self.deadline = deadline
        self._scopes: dict[str, str | None] = {}
        self._everything: dict[str, frozenset[str]] = {}

    def loaded_by(self, folder: str, specifier: str) -> set[str]:
        """Installed paths of the files that code in ``folder`` can load as ``specifier``."""
        self.deadline.check()
        if is_relative_specifier(specifier):
            return self._files(folder, specifier)
        if specifier.startswith("#"):
            return self._imported(folder, specifier)
        if specifier in NODE_BUILTINS or specifier.startswith("node:"):
            return set()
        return self._package(folder, specifier)

    def builtins_for(self, folder: str, specifier: str) -> set[str]:
        """The modules of Node that "imports" gives for a specifier such as "#x"."""
        found = set()
        scope = self.scope(folder) if specifier.startswith("#") else None
        for target in self._import_targets(scope, specifier) if scope else ():
            name = (target or "").removeprefix("node:")
            if name != target or name.partition("/")[0] in NODE_BUILTINS:
                found.add(name)
        return found

    def leaves_package(self, folder: str, specifier: str) -> bool:
        """Whether ``specifier`` is the path of a file that is not in the package."""
        if is_relative_specifier(specifier):
            return self.files.inside(folder, url_path(specifier)) is None
        return _ABSOLUTE_RE.match(specifier) is not None

    def scope(self, folder: str) -> str | None:
        """The folder with the package.json that applies to code in ``folder``."""
        passed = []
        while folder not in self._scopes:
            self.deadline.check()
            passed.append(folder)
            if self.files.lookup(f"{folder}/package.json"):
                self._scopes[folder] = folder
            elif not folder.startswith(f"{self.files.root}/"):
                self._scopes[folder] = None
            else:
                folder = posixpath.dirname(folder)
        found = self._scopes[folder]
        self._scopes.update(dict.fromkeys(passed, found))
        return found

    def _files(self, folder: str, path: str) -> set[str]:
        """What a path leads to, taken as it is and as a URL."""
        found = set()
        for spelling in {path.replace("\\", "/"), url_path(path)}:
            # Node looks for a folder only, not for "lib.js", if the path ends like one.
            folder_only = spelling.rpartition("/")[2] in ("", ".", "..")
            target = self.files.inside(folder, spelling)
            found.add(self.files.resolve(target, folder_only=folder_only))
        return {file for file in found if file}

    def _package(self, folder: str, specifier: str) -> set[str]:
        parts = specifier.replace("\\", "/").split("/")
        size = 2 if specifier.startswith("@") else 1
        name = "/".join(parts[:size])
        if not all(parts[:size]) or len(parts) < size:
            return set()
        request = "/".join([".", *parts[size:]])
        found = set()

        scope = self.scope(folder)
        for manifest in self.files.manifests(scope) if scope else ():
            if manifest.get("name") == name:
                found |= self._exported(scope, manifest, request)

        while folder.startswith(self.files.root):
            self.deadline.check()
            if not folder.endswith("/node_modules"):
                bundled = self._in_folder(f"{folder}/node_modules/{name}", request)
                if bundled:
                    return found | bundled
            if folder == self.files.root:
                break
            folder = posixpath.dirname(folder)
        # The package itself lies in a folder of its name.
        if self.files.name and self.files.name.casefold() == name.casefold():
            found |= self._in_folder(self.files.root, request)
        return found

    def _in_folder(self, home: str, request: str) -> set[str]:
        """What ``request``, such as "." or "./lib/a.js", leads to in the package at ``home``."""
        if request == ".":
            file = self.files.resolve(home)  # node_modules/name.js comes before the folder
            found = {file} if file else set()
        else:
            found = self._files(home, request)
        for manifest in self.files.manifests(home):
            found |= self._exported(home, manifest, request)
        return found

    def _exported(self, home: str, manifest: Mapping[str, Any], request: str) -> set[str]:
        found = set()
        for target in self._targets(_entries(manifest.get("exports")), request):
            found |= self._target_files(home, target)
        return found

    def _imported(self, folder: str, specifier: str) -> set[str]:
        found = set()
        scope = self.scope(folder)
        for target in self._import_targets(scope, specifier) if scope else ():
            if target is None or target.startswith((".", "/", "#")):
                found |= self._target_files(scope, target)
            else:
                found |= self._package(scope, target)
        return found

    def _import_targets(self, scope: str, specifier: str) -> Iterator[str | None]:
        for manifest in self.files.manifests(scope):
            table = manifest.get("imports")
            if isinstance(table, dict):
                yield from self._targets(table, specifier)

    def _target_files(self, home: str, target: str | None) -> Set[str]:
        if target is None:
            if home not in self._everything:
                self._everything[home] = frozenset(self.files.matching(f"{home}/", ""))
            return self._everything[home]
        path = self.files.inside(home, url_path(target)) if target.startswith("./") else None
        file = self.files.lookup(path) if path else None
        return {file} if file else set()

    def _targets(self, table: Mapping[str, Any], request: str) -> Iterator[str | None]:
        """What a table such as "exports" gives for ``request``.

        None stands for a target too long to look at, which can be any file: Node skips tabs and
        trailing spaces, so the length says nothing about the path.
        """
        for value, matched in self._matches(table, request):
            for target in _strings(value):
                self.deadline.check()
                if (
                    len(target) > _MAX_TARGET
                    or len(target) + target.count("*") * len(matched) > _MAX_TARGET
                ):
                    yield None
                else:
                    yield target.replace("*", matched)

    def _matches(self, table: Mapping[str, Any], request: str) -> Iterator[tuple[Any, str]]:
        """The entries for ``request``, each with the text that stands for a "*"."""
        if request in table:
            yield table[request], ""
        for key, value in table.items():
            self.deadline.check()
            start, star, end = key.partition("*")
            if (
                star
                and len(request) >= len(start) + len(end)
                and request.startswith(start)
                and request.endswith(end)
            ):
                yield value, request[len(start) : len(request) - len(end)]


def _entries(exports: Any) -> Mapping[str, Any]:
    """ "exports" as a table; alone, a target or a set of conditions is for the package itself."""
    if isinstance(exports, dict) and any(key.startswith(".") for key in exports):
        return exports
    return {".": exports}


def _strings(value: Any) -> Iterator[str]:
    """All targets in an entry, whatever the condition, except declarations for TypeScript."""
    pending = [value]
    while pending:
        value = pending.pop()
        if isinstance(value, str):
            yield value
        elif isinstance(value, list):
            pending.extend(value)
        elif isinstance(value, dict):
            pending.extend(v for k, v in value.items() if not k.startswith(TYPES_CONDITION))
