"""Find package files the way npm lays them out and Node resolves them.

npm installs a tarball by dropping the first path component of every entry, so ``package/a.js``
and ``other/a.js`` are written to the same file. Lookups here use that installed path (under the
package's main root), and each installed path keeps every archive entry written there: which copy
an installer keeps is not something a scanner should bet on, so callers look at all of them.

Paths that differ only in case count as one path, because Windows and macOS file systems ignore
case: ``node Install.js`` runs ``install.js`` there, and ``PACKAGE.JSON`` replaces ``package.json``.

Bun tries more names than Node. Which one it takes of several depends on its version and on how the
file is loaded, so for Bun every one of them is an answer, and so is what Node would load: commands
of a package that ask for node run with it.
"""

from __future__ import annotations

import posixpath
import re
from bisect import bisect_left
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from ..models import ArchiveFile
from ..untrusted import parse_json

# Node's CommonJS resolution: the path as given, then these extensions, then a folder's
# package.json "main", then the folder's index file.
_FILE_SUFFIXES = ("", ".js", ".json", ".node", ".cjs", ".mjs")
_INDEX_FILES = ("index.js", "index.json", "index.node", "index.cjs", "index.mjs")
_BUN_SUFFIXES = (*_FILE_SUFFIXES[1:], ".ts", ".tsx", ".mts", ".cts", ".jsx")
TYPESCRIPT_SUFFIXES = (".ts", ".tsx", ".mts", ".cts")
# TypeScript code asks for "./x.js" when it means "./x.ts".
_COMPILED_RE = re.compile(r"\.[cm]?jsx?$", re.IGNORECASE)
MAIN_FIELDS = ("main", "module", "jsnext:main")  # Node only reads the first
_DRIVE_RE = re.compile(r"^[A-Za-z]:")

# require('fs') always loads the built-in module, even if node_modules/fs exists.
NODE_BUILTINS = frozenset(
    {
        "assert",
        "async_hooks",
        "buffer",
        "child_process",
        "cluster",
        "console",
        "constants",
        "crypto",
        "dgram",
        "diagnostics_channel",
        "dns",
        "domain",
        "events",
        "fs",
        "http",
        "http2",
        "https",
        "inspector",
        "module",
        "net",
        "os",
        "path",
        "perf_hooks",
        "process",
        "punycode",
        "querystring",
        "readline",
        "repl",
        "stream",
        "string_decoder",
        "sys",
        "timers",
        "tls",
        "trace_events",
        "tty",
        "url",
        "util",
        "v8",
        "vm",
        "wasi",
        "worker_threads",
        "zlib",
    }
)


@dataclass(frozen=True, slots=True)
class Copy:
    path: str  # archive path, used for evidence
    text: str | None  # None when the archive reader did not read the file as text
    data: bytes | None = None  # what it kept instead
    may_be_code: bool = True

    @property
    def runnable(self) -> bool:
        """Whether ``source`` has what Node would run."""
        return self.text is not None or self.data is not None

    def source(self) -> str:
        """The file as Node reads it when it runs the file."""
        return self.text if self.text is not None else (self.data or b"").decode("utf-8", "replace")


class PackageFiles:
    """Regular files of one package, keyed by installed path."""

    def __init__(
        self,
        root: str,
        copies: Mapping[str, Sequence[Copy]],
        name: str | None = None,
        *,
        for_bun: bool = False,
    ) -> None:
        self.root = root
        self.for_bun = for_bun  # set as soon as an install script turns out to use it, too
        self.name = name  # the package's own, which is also the name of its folder
        # Copies of a package.json that were looked at and could not be read.
        self.unread_manifests: set[str] = set()
        self._manifests: dict[str, tuple[Mapping[str, Any], ...]] = {}
        self._spelling: dict[str, str] = {}
        self._in_order: list[str] | None = None  # the same paths, once they are needed
        self._by_name: dict[str, list[str]] | None = None  # by name, once they are needed
        self._stems: set[str] | None = None  # the names without their endings
        merged: dict[str, list[Copy]] = {}
        for path, found in copies.items():
            spelling = self._spelling.setdefault(path.casefold(), path)
            merged.setdefault(spelling, []).extend(found)
        self._copies = {path: tuple(found) for path, found in merged.items()}

    @classmethod
    def from_texts(cls, root: str, texts: Mapping[str, str | None]) -> PackageFiles:
        """One copy per path, the archive path being the installed path."""
        return cls(root, {path: (Copy(path, text),) for path, text in texts.items()})

    @classmethod
    def from_entries(
        cls,
        root: str,
        entries: Iterable[ArchiveFile],
        name: str | None = None,
        *,
        for_bun: bool = False,
    ) -> PackageFiles:
        copies: dict[str, list[Copy]] = {}
        for entry in entries:
            if entry.kind != "file" or "/" not in entry.path:
                continue  # a top-level file has nothing left once the first component is dropped
            installed = installed_path(root, entry.path)
            copy = Copy(entry.path, entry.text, entry.data, entry.may_be_code)
            copies.setdefault(installed, []).append(copy)
        return cls(root, copies, name, for_bun=for_bun)

    def __contains__(self, path: object) -> bool:
        return isinstance(path, str) and self.lookup(path) is not None

    def lookup(self, path: str) -> str | None:
        """The installed path of a file as this object spells it: the first spelling found."""
        return self._spelling.get(path.casefold())

    def spelled(self, path: str) -> str:
        """``path`` in the spelling of ``lookup``, or as given if there is no such file."""
        return self.lookup(path) or path

    def copies(self, path: str) -> tuple[Copy, ...]:
        return self._copies.get(self.spelled(path), ())

    def readable(self, path: str) -> bool:
        """True if every copy at ``path`` was read as text, or for Bun at least kept."""
        found = self.copies(path)
        source = self.for_bun and path.lower().endswith((*TYPESCRIPT_SUFFIXES, ".jsx"))
        return bool(found) and all(c.runnable if source else c.text is not None for c in found)

    def runnable(self, path: str) -> bool:
        """True if every copy at ``path`` can be analysed as the code Node would run."""
        found = self.copies(path)
        return bool(found) and all(c.runnable for c in found)

    def called(self, name: str) -> list[str]:
        """Installed paths of the files that are called ``name`` or, with its folder, ``a/name``."""
        if self._by_name is None:
            self._by_name = {}
            for folded, path in self._spelling.items():
                parts = folded.split("/")
                for known in {parts[-1], "/".join(parts[-2:])}:
                    self._by_name.setdefault(known, []).append(path)
        return self._by_name.get(name.casefold(), [])

    def has_stem(self, name: str) -> bool:
        """Whether a file is called ``name`` and one more ending."""
        if self._stems is None:
            self._stems = {
                posixpath.splitext(path)[0].rpartition("/")[2] for path in self._spelling
            }
        return name.casefold() in self._stems

    def matching(self, prefix: str, suffix: str) -> list[str]:
        """Installed paths that start and end like this, ignoring case."""
        prefix, suffix = prefix.casefold(), suffix.casefold()
        return [
            path
            for folded, path in self._spelling.items()
            if folded.startswith(prefix) and folded.endswith(suffix)
        ]

    def has_folder(self, path: str) -> bool:
        """Whether there is a file somewhere below ``path``."""
        if self._in_order is None:
            self._in_order = sorted(self._spelling)
        prefix = f"{path.casefold()}/"
        index = bisect_left(self._in_order, prefix)
        return index < len(self._in_order) and self._in_order[index].startswith(prefix)

    def inside(self, base: str, argument: str) -> str | None:
        """``argument`` joined to the folder ``base``, or None if it leaves the package.

        The folder of the package itself counts as inside it: ``node .`` runs its main file.
        """
        argument = argument.replace("\\", "/")
        if not argument or argument.startswith("/") or _DRIVE_RE.match(argument):
            return None
        path = posixpath.normpath(posixpath.join(base, argument))
        if path == self.root or path.startswith(f"{self.root}/"):
            return path
        if not self.name:
            return None
        # "../name/a.js" leaves the package folder and comes back.
        home = f"/node_modules/{self.name}"
        path = posixpath.normpath(f"{home}{base.removeprefix(self.root)}/{argument}")
        if not f"{path}/".casefold().startswith(f"{home}/".casefold()):
            return None
        return self.root + path[len(home) :]

    def resolve(self, path: str | None, *, folder_only: bool = False) -> str | None:
        """The installed file Node loads for ``path``, as ``require`` or ``node <path>`` would."""
        if path is None:
            return None
        if not folder_only:
            found = self._with_suffix(path)
            if found:
                return found
        for manifest in self.manifests(path):
            main = manifest.get("main")
            if isinstance(main, str) and main:
                target = self.inside(path, main)
                if target and target != path:
                    found = self._with_suffix(target) or self._index(target)
                    if found:
                        return found
                break
        return self._index(path)

    def loadable(self, path: str | None, *, folder_only: bool = False) -> set[str]:
        """Every installed file that loading ``path`` can run, with Node or with Bun."""
        found = self.resolve(path, folder_only=folder_only)
        files = {found} if found else set()
        if path is None or not self.for_bun:
            return files
        named = self.named(path)  # also for "./lib/", if there is a file "lib"
        files |= named
        if named and not folder_only:
            return files
        for manifest in self.manifests(path):
            for field in MAIN_FIELDS:
                main = manifest.get(field)
                target = self.inside(path, main) if isinstance(main, str) and main else None
                if target and target != path:
                    files |= self.named(target) or self._present(f"{target}/index", _BUN_SUFFIXES)
        return files | self._present(f"{path}/index", _BUN_SUFFIXES)

    def named(self, path: str) -> set[str]:
        """The file at ``path``, or for Bun what it takes for it if there is none."""
        exact = self.lookup(path)
        if exact or not self.for_bun:
            return {exact} if exact else set()
        found = self._present(path, _BUN_SUFFIXES)
        source, renamed = _COMPILED_RE.subn("", path)
        return found | self._present(source, TYPESCRIPT_SUFFIXES) if renamed else found

    def _present(self, path: str, suffixes: Iterable[str]) -> set[str]:
        return {found for suffix in suffixes if (found := self.lookup(f"{path}{suffix}"))}

    def manifests(self, folder: str) -> tuple[Mapping[str, Any], ...]:
        """What the package.json in ``folder`` says, one for each copy of it, the last one first."""
        path = self.lookup(f"{folder}/package.json")
        if path is None:
            return ()
        if path not in self._manifests:
            parsed = []
            for copy in reversed(self.copies(path)):
                try:
                    content = parse_json(copy.text or "")
                except ValueError:
                    self.unread_manifests.add(copy.path)
                else:
                    parsed += [content] if isinstance(content, dict) else []
            self._manifests[path] = tuple(parsed)
        return self._manifests[path]

    def _with_suffix(self, path: str) -> str | None:
        for suffix in _FILE_SUFFIXES:
            found = self.lookup(f"{path}{suffix}")
            if found:
                return found
        return None

    def _index(self, path: str) -> str | None:
        for name in _INDEX_FILES:
            found = self.lookup(f"{path}/{name}")
            if found:
                return found
        return None


def installed_path(root: str, archive_path: str) -> str:
    """Where npm writes an archive entry, expressed under the package's main root."""
    rest = archive_path.split("/", 1)[1] if "/" in archive_path else archive_path
    return f"{root}/{rest}"
