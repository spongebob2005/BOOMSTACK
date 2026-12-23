"""Find package files the way npm lays them out and Node resolves them.

npm installs a tarball by dropping the first path component of every entry, so ``package/a.js``
and ``other/a.js`` are written to the same file. Lookups here use that installed path (under the
package's main root), and each installed path keeps every archive entry written there: which copy
an installer keeps is not something a scanner should bet on, so callers look at all of them.

Paths that differ only in case count as one path, because Windows and macOS file systems ignore
case: ``node Install.js`` runs ``install.js`` there, and ``PACKAGE.JSON`` replaces ``package.json``.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from ..models import ArchiveFile
from ..untrusted import parse_json

# Node's CommonJS resolution: the path as given, then these extensions, then a folder's
# package.json "main", then the folder's index file.
_FILE_SUFFIXES = ("", ".js", ".json", ".node", ".cjs", ".mjs")
_INDEX_FILES = ("index.js", "index.json", "index.node", "index.cjs", "index.mjs")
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
        self, root: str, copies: Mapping[str, Sequence[Copy]], name: str | None = None
    ) -> None:
        self.root = root
        self.name = name  # the package's own, which is also the name of its folder
        self._spelling: dict[str, str] = {}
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
        cls, root: str, entries: Iterable[ArchiveFile], name: str | None = None
    ) -> PackageFiles:
        copies: dict[str, list[Copy]] = {}
        for entry in entries:
            if entry.kind != "file" or "/" not in entry.path:
                continue  # a top-level file has nothing left once the first component is dropped
            installed = installed_path(root, entry.path)
            copy = Copy(entry.path, entry.text, entry.data, entry.may_be_code)
            copies.setdefault(installed, []).append(copy)
        return cls(root, copies, name)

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
        """True if every copy at ``path`` was read as text."""
        found = self.copies(path)
        return bool(found) and all(c.text is not None for c in found)

    def runnable(self, path: str) -> bool:
        """True if every copy at ``path`` can be analysed as the code Node would run."""
        found = self.copies(path)
        return bool(found) and all(c.runnable for c in found)

    def matching(self, prefix: str, suffix: str) -> list[str]:
        """Installed paths that start and end like this, ignoring case."""
        prefix, suffix = prefix.casefold(), suffix.casefold()
        return [
            path
            for folded, path in self._spelling.items()
            if folded.startswith(prefix) and folded.endswith(suffix)
        ]

    def inside(self, base: str, argument: str) -> str | None:
        """``argument`` joined to the folder ``base``, or None if it leaves the package."""
        argument = argument.replace("\\", "/")
        if not argument or argument.startswith("/") or _DRIVE_RE.match(argument):
            return None
        path = posixpath.normpath(posixpath.join(base, argument))
        if path.startswith(f"{self.root}/"):
            return path
        if not self.name:
            return None
        # "../name/a.js" leaves the package folder and comes back.
        home = f"/node_modules/{self.name}"
        path = posixpath.normpath(f"{home}{base.removeprefix(self.root)}/{argument}")
        if not path.casefold().startswith(f"{home}/".casefold()):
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
        manifest = self.lookup(f"{path}/package.json")
        main = self._main(manifest) if manifest else None
        if main:
            target = self.inside(path, main)
            if target and target != path:
                found = self._with_suffix(target) or self._index(target)
                if found:
                    return found
        return self._index(path)

    def resolve_package(self, folder: str, specifier: str) -> str | None:
        """A bare ``require('name/sub')`` from ``folder``, looked up in bundled node_modules."""
        if specifier.startswith("node:"):
            return None
        parts = specifier.split("/")
        if parts[0] in NODE_BUILTINS or any(p in ("", ".", "..") for p in parts):
            return None
        if specifier.startswith("@") and len(parts) < 2:
            return None
        own = f"{specifier}/".partition(f"{self.name}/") if self.name else ("", "", "")
        if own[1] and not own[0]:  # a package can load itself by its name
            return self.resolve(f"{self.root}/{own[2]}".rstrip("/"))
        directory = folder
        while directory.startswith(self.root):
            if not directory.endswith("/node_modules"):
                found = self.resolve(f"{directory}/node_modules/{specifier}")
                if found:
                    return found
            if directory == self.root:
                return None
            directory = posixpath.dirname(directory)
        return None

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

    def _main(self, manifest: str) -> str | None:
        for copy in reversed(self.copies(manifest)):
            if copy.text is None:
                continue
            try:
                parsed = parse_json(copy.text)
            except ValueError:
                continue
            main = parsed.get("main") if isinstance(parsed, dict) else None
            if isinstance(main, str) and main.strip():
                return main.strip()
        return None


def installed_path(root: str, archive_path: str) -> str:
    """Where npm writes an archive entry, expressed under the package's main root."""
    rest = archive_path.split("/", 1)[1] if "/" in archive_path else archive_path
    return f"{root}/{rest}"
