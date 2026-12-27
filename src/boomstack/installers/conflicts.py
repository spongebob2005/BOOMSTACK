"""Find what two packages would both put in the same place.

pip writes a file over the one that is there, without a word, whichever package that belongs to.
A package can so change what another one does, and nothing in either of them shows it. A module
needs no file of the same name for that: Python takes ``helper/__init__.py`` or a compiled
``helper`` before ``helper.py``, and any of them before a folder ``helper`` without such a file,
which several packages can share. Two packages that have the same file do no harm.

What is installed already is read from the lists of files (``RECORD``) that pip keeps, for which no
Python has to be started.
"""

from __future__ import annotations

import base64
import binascii
import csv
import hashlib
import re
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, replace

from ..ecosystems.pypi.wheel import installed_path
from ..features.py_build import read_entry_points
from ..models import ArchiveContents, ArchiveFile
from .plan import PlannedPackage

# By place, in words that fit every Python: "module demo.a", "file demo/a.txt", "command demo",
# "data file share/a.txt". The value is the sha256 of the content in hex, "" if nobody knows it, or
# ``_SHARED`` for a module that is only a folder.
Files = Mapping[str, str]
# The project that a place belongs to, and the value as above.
Owner = tuple[str, str]

_SHARED = "folder"
_EMPTY = hashlib.sha256(b"").hexdigest()
# "google" and "google.cloud" are shared. More are not in use, and a path can have thousands.
_MAX_SHARED = 4
_COMMAND_GROUPS = ("console_scripts", "gui_scripts")
_DATA_RE = re.compile(r"[^/]+\.data/(?P<kind>scripts|data)/(?P<path>.+)", re.DOTALL)
_SITE_RE = re.compile(r"lib(?:64)?/(?:python[0-9.]+t?/)?(?:site|dist)-packages/")
_COMMANDS_RE = re.compile(r"(?:bin|scripts)/(?=[^/]+\Z)")
# "helper.cpython-312-x86_64-linux-gnu.so" is the module "helper".
_MODULE_RE = re.compile(r"(?P<name>[^.]+?)(?:/__init__)?(?:\.pyc?|(?:\.[^/.]+)*\.(?:so|pyd))")
# A package can have thousands of files with names of any length, and all of them are sent from one
# process to another.
_MAX_PLACE_CHARS = 200


@dataclass(frozen=True, slots=True)
class Conflict:
    package: PlannedPackage
    other: str  # a project of the same plan, or one that is installed
    what: str  # the first place that both have
    count: int  # of such places


def files_of(contents: ArchiveContents) -> dict[str, str]:
    """Where the files of a wheel go."""
    found: dict[str, str] = {}
    for file in contents.files:
        if file.kind == "dir":
            continue
        folder, _, name = file.path.partition("/")
        if not folder.lower().endswith(".dist-info"):
            found[shortened(_place_in_wheel(file.path))] = digest(file)
        elif name == "entry_points.txt":
            for group, command, target in read_entry_points(file.text or ""):
                if group in _COMMAND_GROUPS:
                    content = hashlib.sha256(target.encode("utf-8", "replace")).hexdigest()
                    found[shortened(_command(command))] = content
    return _with_shared(found)


def _with_shared(files: dict[str, str]) -> dict[str, str]:
    for place in tuple(files):
        kind, _, name = place.partition(" ")
        if kind == "module":
            folders = name.split(".", _MAX_SHARED)[:-1]
            for count in range(1, len(folders) + 1):
                files.setdefault(f"module {'.'.join(folders[:count])}", _SHARED)
    return files


def digest(file: ArchiveFile) -> str:
    """The sha256 of the content in hex, or "" if the scan did not read it."""
    if file.data is not None:  # also of a text that is not valid, which ``text`` has with changes
        return hashlib.sha256(file.data).hexdigest()
    if file.text is None:
        return ""
    return hashlib.sha256(file.text.encode("utf-8", "surrogatepass")).hexdigest()


def shortened(place: str) -> str:
    """The same place, but not longer than it has to be to tell it from all others."""
    if len(place) <= _MAX_PLACE_CHARS:
        return place
    return place[:_MAX_PLACE_CHARS] + hashlib.sha256(place.encode("utf-8", "replace")).hexdigest()


def _place_in_wheel(path: str) -> str:
    match = _DATA_RE.fullmatch(path)
    if match is None:
        return _place_in_packages(installed_path(path).casefold())
    if match["kind"] == "scripts":
        return _command(match["path"])
    return _place_in_environment(match["path"])


def _place_in_packages(path: str) -> str:
    match = _MODULE_RE.fullmatch(path)
    return f"file {path}" if match is None else f"module {match['name'].replace('/', '.')}"


def _place_in_environment(path: str) -> str:
    """``path`` is relative to the folder of the environment."""
    path = path.casefold()
    if match := _SITE_RE.match(path):
        return _place_in_packages(path[match.end() :])
    if match := _COMMANDS_RE.match(path):
        return _command(path[match.end() :])
    return f"data file {path}"


def _command(name: str) -> str:
    # pip makes a program for Windows of what a wheel calls "demo".
    return f"command {name.casefold().removesuffix('.exe')}"


def read_record(text: str) -> dict[str, str]:
    """The same as ``files_of`` for a package that is installed, from the list of its files."""
    found: dict[str, str] = {}
    try:
        for row in csv.reader(text.splitlines()):
            if len(row) >= 2 and row[0] and ".dist-info/" not in row[0]:
                found[shortened(_place_in_record(row[0].replace("\\", "/")))] = _recorded(row[1])
    except csv.Error:
        pass  # what follows cannot be read
    return _with_shared(found)


def _place_in_record(path: str) -> str:
    """``path`` is relative to the folder for packages, and "../" leads out of it."""
    if not path.startswith("../"):
        return _place_in_packages(path.casefold())
    return _place_in_environment(path.replace("../", ""))


def _recorded(digest: str) -> str:
    kind, _, value = digest.partition("=")
    if kind != "sha256":
        return ""
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).hex()
    except (binascii.Error, ValueError):
        return ""


def _is_same(digest: str, other: str) -> bool:
    # An empty "__init__.py" makes a module of a shared folder, but does nothing in it.
    return digest != "" and (digest == other or {digest, other} == {_SHARED, _EMPTY})


def find_conflicts(
    packages: Sequence[tuple[PlannedPackage, Files]],
    owners: Callable[[Collection[str]], Mapping[str, Owner]],
) -> tuple[Conflict, ...]:
    """``owners`` tells to which installed projects places belong, of those that will stay."""
    taken = dict(owners({place for _, files in packages for place in files}))
    found: dict[tuple[str, str], Conflict] = {}
    for package, files in packages:
        for place, digest in files.items():
            other, content = taken.setdefault(place, (package.name, digest))
            if other == package.name or _is_same(digest, content):
                continue
            before = found.get((package.name, other), Conflict(package, other, place, 0))
            found[package.name, other] = replace(before, count=before.count + 1)
    return tuple(found.values())
