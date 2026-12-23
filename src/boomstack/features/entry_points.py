"""Find the files that run when an npm package is loaded or its commands are started.

``require('name')`` and the commands in ``bin`` run whatever file package.json names, and Node
takes a file with an unknown extension for JavaScript. A package can therefore keep its code in
"data.txt", where looking for ``.js`` files does not find it.
"""

from __future__ import annotations

import posixpath
from collections.abc import Iterator, Mapping
from typing import Any
from urllib.parse import unquote

from ..deadline import Deadline
from .package_files import PackageFiles

# The conditions in "exports" that Node or Bun can choose. Others, such as "types" and "browser",
# are for tools that do not run the file on the machine that installed it.
_CONDITIONS = frozenset(
    {"node", "node-addons", "import", "require", "module-sync", "default", "bun"}
)
# Each wildcard is compared with every file. Real packages have a few; with more than this, every
# file counts as an entry point, which costs less than matching them.
_MAX_WILDCARDS = 100


def entry_points(
    manifest: Mapping[str, Any], folder: str, files: PackageFiles, deadline: Deadline
) -> set[str]:
    """Installed paths of the files that the package.json in ``folder`` lets others run."""
    found: set[str | None] = set()
    main = manifest.get("main")
    if isinstance(main, str) and main:
        found.add(files.resolve(files.inside(folder, main)))
    for command in _commands(manifest):
        found.add(files.lookup(f"{folder}/{command}"))
    command_folder = _table(manifest.get("directories")).get("bin")
    if isinstance(command_folder, str) and (inside := _confined(command_folder)):
        found.update(files.matching(f"{folder}/{inside}/", ""))
    wildcards: set[tuple[str, str]] = set()
    for target in _targets(manifest):
        prefix, wildcard, suffix = target.partition("*")
        if wildcard:
            wildcards.add((prefix, suffix))
        else:
            found.add(files.lookup(f"{folder}/{target}"))
    # "./*" alone offers every file under its own name, which is no more than a package without
    # "exports" does.
    wildcards.discard(("", ""))
    if len(wildcards) > _MAX_WILDCARDS:
        wildcards = {("", "")}
    for prefix, suffix in wildcards:
        deadline.check()
        found.update(files.matching(f"{folder}/{prefix}", suffix))
    return {path for path in found if path}


def _table(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, dict) else {}


def _confined(path: str) -> str:
    """A path below the package folder; npm turns "../x" into "x"."""
    return posixpath.normpath("/" + path.replace("\\", "/")).strip("/")


def _commands(manifest: Mapping[str, Any]) -> Iterator[str]:
    commands = manifest.get("bin")
    for path in commands.values() if isinstance(commands, dict) else [commands]:
        if isinstance(path, str):
            yield _confined(path)


def _targets(manifest: Mapping[str, Any]) -> Iterator[str]:
    """The files in "exports" and "imports", relative to the package folder."""
    pending = [manifest.get("exports"), *_table(manifest.get("imports")).values()]
    while pending:
        value = pending.pop()
        if isinstance(value, list):
            pending.extend(value)
        elif isinstance(value, dict):
            pending.extend(v for k, v in value.items() if k in _CONDITIONS or k.startswith("."))
        elif isinstance(value, str) and value.startswith("./"):
            # Node reads a target as a URL.
            path = unquote(value.partition("?")[0].partition("#")[0])
            yield posixpath.normpath(path.replace("\\", "/"))
