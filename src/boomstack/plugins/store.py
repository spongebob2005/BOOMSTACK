"""The plugins that the user added: read what a file says about itself, keep it, load it again.

A plugin is one Python file with a class ``Plugin`` (see docs/plugins.md). What the class says about
itself is read from the source without running it, so that ``plugin add`` can show it first.

``~/.boomstack/plugins`` holds a copy of each file, named by its sha256, and ``plugins.json`` with
the ones in use. A scan runs exactly the bytes that were added. If they are gone or changed, or
the list cannot be read, there is no scan: to go on without a check that somebody asked for would
look like a clean result.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import tempfile
import warnings
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, get_args

from ..acquisition.integrity import ACQUISITION_PLUGIN_ID
from ..advisories import PLUGIN_ID as ADVISORY_PLUGIN_ID
from ..models import Ecosystem
from ..policy.engine import POLICY_PLUGIN_ID
from ..untrusted import parse_json
from .external import ExternalPlugin
from .registry import builtin_plugins

_INDEX = "plugins.json"
_MAX_SOURCE_BYTES = 1024 * 1024
_CLASS = "Plugin"
_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")
_MAX_ID = 40
_VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+-]{0,39}\Z")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
_MAX_SUMMARY = 200


class PluginStoreError(ValueError):
    """A plugin cannot be added, or one that was added cannot be used. The message says why."""


@dataclass(frozen=True, slots=True)
class _Entry:
    sha256: str
    mandatory: bool


@dataclass(frozen=True, slots=True)
class Added:
    """What is known about a plugin that is in use, even if it could not be run."""

    version: str | None  # None if its copy is gone, was changed or cannot be used
    mandatory: bool


def default_folder() -> Path:
    return Path.home() / ".boomstack" / "plugins"


def read_plugin(path: Path, *, mandatory: bool, timeout_s: int) -> ExternalPlugin:
    """The plugin in the file at ``path``, which is not run."""
    try:
        with path.open("rb") as handle:
            source = handle.read(_MAX_SOURCE_BYTES + 1)
    except OSError as exc:
        raise PluginStoreError(
            f"cannot read {path}: {exc.strerror}; a plugin is added from a file, "
            "such as ./my_check.py"
        ) from exc
    return _describe(source, str(path), mandatory, timeout_s)


def add(plugin: ExternalPlugin, folder: Path) -> None:
    """Keep ``plugin`` for all later scans, in place of one with the same id."""
    index = _read_index(folder)
    old = index.get(plugin.id)
    try:
        folder.mkdir(parents=True, exist_ok=True)
        # The file first: a crash in between leaves a file nobody uses, and no entry without one.
        _write(_file(folder, plugin.sha256), plugin.source)
        _write_index(folder, {**index, plugin.id: _Entry(plugin.sha256, plugin.mandatory)})
        if old is not None and old.sha256 != plugin.sha256:
            _file(folder, old.sha256).unlink(missing_ok=True)
    except OSError as exc:
        raise PluginStoreError(f"cannot write to {folder}: {exc.strerror}") from exc


def find(plugin_id: str, folder: Path) -> Added | None:
    """The plugin that one with the same id would replace, or None if there is none."""
    entry = _read_index(folder).get(plugin_id)
    if entry is None:
        return None
    try:
        version = _load(folder, plugin_id, entry, timeout_s=0).version
    except PluginStoreError:
        version = None  # to add it again is the way out, so this must not stop it
    return Added(version, entry.mandatory)


def remove(plugin_id: str, folder: Path) -> None:
    index = _read_index(folder)
    if plugin_id not in index:
        raise PluginStoreError(f"no plugin {plugin_id!r} was added")
    entry = index.pop(plugin_id)
    try:
        _write_index(folder, index)
        _file(folder, entry.sha256).unlink(missing_ok=True)
    except OSError as exc:
        raise PluginStoreError(f"cannot write to {folder}: {exc.strerror}") from exc


def load_added(folder: Path, *, timeout_s: int) -> tuple[ExternalPlugin, ...]:
    """The plugins in use, in the order of their ids."""
    return tuple(
        _load(folder, plugin_id, entry, timeout_s)
        for plugin_id, entry in sorted(_read_index(folder).items())
    )


def _load(folder: Path, plugin_id: str, entry: _Entry, timeout_s: int) -> ExternalPlugin:
    remove_it = f"run `boomstack plugin remove {plugin_id}`"
    # A newer BoomStack can have a check of its own with an id that was free before.
    if plugin_id in _taken_ids():
        # With another id it is a new plugin, which would be optional.
        option = " and `--mandatory`" if entry.mandatory else ""
        raise PluginStoreError(
            f"the added plugin {plugin_id!r} has the id of a check that BoomStack now has itself; "
            f"{remove_it}, and to keep yours, add it again with another id{option}"
        )
    advice = f"add it again, or {remove_it}"
    try:
        source = _file(folder, entry.sha256).read_bytes()
    except OSError as exc:
        raise PluginStoreError(
            f"the file of the added plugin {plugin_id!r} cannot be read: {exc.strerror}; {advice}"
        ) from exc
    if hashlib.sha256(source).hexdigest() != entry.sha256:
        raise PluginStoreError(f"the added plugin {plugin_id!r} was changed on disk; {advice}")
    try:
        plugin = _describe(source, f"plugin {plugin_id}", entry.mandatory, timeout_s)
    except PluginStoreError as exc:  # this version of BoomStack or Python can want more of a file
        raise PluginStoreError(f"{exc}; {remove_it}, or add a file that can be used") from exc
    if plugin.id != plugin_id:
        raise PluginStoreError(
            f"the added plugin {plugin_id!r} calls itself {plugin.id!r}; {advice}"
        )
    return plugin


# What a file says about itself


def _describe(source: bytes, origin: str, mandatory: bool, timeout_s: int) -> ExternalPlugin:
    if len(source) > _MAX_SOURCE_BYTES:
        raise PluginStoreError(f"{origin} is larger than {_MAX_SOURCE_BYTES // 1024} KB")
    declared = _declared(source, origin)

    def text(name: str) -> str:
        value = declared.get(name)
        if not isinstance(value, str) or not value.strip():
            raise PluginStoreError(
                f"{origin}: class {_CLASS} has to set {name!r} to a text written out in the file"
            )
        return value

    plugin_id, version, summary = text("id"), text("version"), text("summary")
    if not _ID_RE.match(plugin_id) or len(plugin_id) > _MAX_ID:
        raise PluginStoreError(
            f"{origin}: the id has to be lowercase words joined by '-', at most {_MAX_ID} "
            f"characters, got {plugin_id!r}"
        )
    if plugin_id in _taken_ids():
        raise PluginStoreError(
            f"{origin}: {plugin_id!r} is the id of a built-in check; give yours another one"
        )
    if not _VERSION_RE.match(version):
        raise PluginStoreError(f"{origin}: {version!r} is not a version such as '1.0.0'")
    if not summary.isprintable() or len(summary) > _MAX_SUMMARY:
        raise PluginStoreError(
            f"{origin}: the summary has to be one line of at most {_MAX_SUMMARY} characters"
        )
    ecosystems = declared.get("ecosystems")
    known = get_args(Ecosystem)
    if (
        not isinstance(ecosystems, set | frozenset | list | tuple)
        or not ecosystems
        or any(name not in known for name in ecosystems)
    ):
        raise PluginStoreError(
            f"{origin}: class {_CLASS} has to set 'ecosystems' to some of {', '.join(known)}"
        )
    return ExternalPlugin(
        id=plugin_id,
        version=version,
        mandatory=mandatory,
        ecosystems=frozenset(ecosystems),
        summary=summary,
        sha256=hashlib.sha256(source).hexdigest(),
        source=source,
        timeout_s=timeout_s,
    )


def _taken_ids() -> frozenset[str]:
    others = {ACQUISITION_PLUGIN_ID, ADVISORY_PLUGIN_ID, POLICY_PLUGIN_ID}
    return frozenset(others | {plugin.id for plugin in builtin_plugins()})


def _declared(source: bytes, origin: str) -> dict[str, Any]:
    """The constants that the class ``Plugin`` sets."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # about the style of somebody else's code
            tree = ast.parse(source)
    except SyntaxError as exc:
        where = f" (line {exc.lineno})" if exc.lineno else ""
        raise PluginStoreError(f"{origin} is not valid Python{where}: {exc.msg}") from exc
    except (ValueError, RecursionError, MemoryError) as exc:
        raise PluginStoreError(f"{origin} cannot be read as Python") from exc
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == _CLASS]
    if not classes:
        raise PluginStoreError(f"{origin} has no class {_CLASS!r}")
    body = classes[-1].body
    if not any(isinstance(node, ast.FunctionDef) and node.name == "analyse" for node in body):
        raise PluginStoreError(f"{origin}: class {_CLASS} has no method 'analyse'")
    declared: dict[str, Any] = {}
    for node in body:
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                declared[target.id] = _constant(value)
    return declared


def _constant(node: ast.expr) -> Any:
    """Its value, or None if the file has to be run to know it."""
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "frozenset"
        and len(node.args) == 1
        and not node.keywords
    ):
        node = node.args[0]
    try:
        value = ast.literal_eval(node)
        hash(value if not isinstance(value, list | set) else tuple(value))
    except (ValueError, TypeError, SyntaxError, RecursionError, MemoryError):
        return None
    return value


# Files


def _file(folder: Path, sha256: str) -> Path:
    return folder / f"{sha256}.py"


def _read_index(folder: Path) -> dict[str, _Entry]:
    path = folder / _INDEX
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise PluginStoreError(f"cannot read {path}: {exc.strerror}") from exc
    try:
        data = parse_json(raw)
        return {_known_id(key): _entry(value) for key, value in data["plugins"].items()}
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise PluginStoreError(
            f"{path} is damaged, so it is not known which plugins were added; "
            "delete it and add them again"
        ) from exc


def _known_id(value: str) -> str:
    if not _ID_RE.match(value):
        raise ValueError(value)
    return value


def _entry(value: Any) -> _Entry:
    entry = _Entry(value["sha256"], value["mandatory"])
    if not _SHA256_RE.match(entry.sha256) or not isinstance(entry.mandatory, bool):
        raise ValueError(value)
    return entry


def _write_index(folder: Path, index: Mapping[str, _Entry]) -> None:
    plugins = {
        plugin_id: {"sha256": entry.sha256, "mandatory": entry.mandatory}
        for plugin_id, entry in sorted(index.items())
    }
    _write(folder / _INDEX, (json.dumps({"plugins": plugins}, indent=2) + "\n").encode("ascii"))


def _write(path: Path, data: bytes) -> None:
    # Written to a temporary file and renamed, so that a crash never leaves half a file.
    fd, temp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(temp, path)
    except BaseException:
        Path(temp).unlink(missing_ok=True)
        raise
