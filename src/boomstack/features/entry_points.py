"""Find the files that run when an npm package is loaded or its commands are started.

``require('name')`` and the commands in ``bin`` run whatever file package.json names. Node
takes a file with an unknown extension for JavaScript, and Bun takes it for TypeScript. A package
can therefore keep its code in "data.txt", where looking for ``.js`` files does not find it.
"""

from __future__ import annotations

import posixpath
from collections.abc import Iterator, Mapping
from typing import Any

from ..deadline import Deadline
from .package_files import MAIN_FIELDS, PackageFiles
from .urls import url_path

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
    for field in MAIN_FIELDS if files.for_bun else MAIN_FIELDS[:1]:
        main = manifest.get(field)
        if isinstance(main, str) and main:
            found |= files.loadable(files.inside(folder, main))
    for command in _commands(manifest):
        found.add(files.lookup(f"{folder}/{command}"))
    command_folder = _table(manifest.get("directories")).get("bin")
    if isinstance(command_folder, str) and (inside := _confined(command_folder)):
        found.update(files.matching(f"{folder}/{inside}/", ""))
    wildcards: set[tuple[str, str]] = set()
    for target in _targets(manifest):
        prefix, wildcard, rest = target.partition("*")
        if wildcard:
            # Every "*" stands for the same text, which is not known here.
            wildcards.add((prefix, rest.rpartition("*")[2]))
        else:
            found |= files.named(f"{folder}/{target}")
    # "./*" alone offers every file under its own name, which is no more than a package without
    # "exports" does.
    wildcards.discard(("", ""))
    if len(wildcards) > _MAX_WILDCARDS:
        wildcards = {("", "")}
    for prefix, suffix in wildcards:
        deadline.check()
        found.update(files.matching(f"{folder}/{prefix}", suffix))
    return {path for path in found if path}


def commands(manifest: Mapping[str, Any], folder: str, files: PackageFiles) -> dict[str, set[str]]:
    """The files behind the commands that npm makes for the package in ``folder``, by name."""
    given = manifest.get("bin")
    if isinstance(given, str):
        given = {str(manifest.get("name")): given}
    found: dict[str, set[str]] = {}
    for name, path in _table(given).items():
        target = files.lookup(f"{folder}/{_confined(path)}") if isinstance(path, str) else None
        if target:
            found.setdefault(_confined(name).rpartition("/")[2].lower(), set()).add(target)
    command_folder = _table(manifest.get("directories")).get("bin")
    if isinstance(command_folder, str) and (inside := _confined(command_folder)):
        for path in files.matching(f"{folder}/{inside}/", ""):
            found.setdefault(posixpath.basename(path).lower(), set()).add(path)
    return found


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
            yield posixpath.normpath(url_path(value))
