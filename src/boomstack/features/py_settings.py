"""Find code that is not in a Python file: in the settings of build tools and of repositories.

A version can come from an expression, a function or a command that ``pyproject.toml`` names. The
tool runs it when pip builds the package, although no Python file of the package shows it. What
such a setting makes the tool do is written as Python here, so that it is analysed like any code.

Tools also call git, Mercurial or Jujutsu to list files or to find a version. The settings of the
repository that these find in the package can name commands, which they then run.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from .py_source import file_bytes
from .python_files import PythonFiles

# Tables of tools that load a function which one of their settings names, or start a command.
_CALLING_TOOLS = (
    *("setuptools_scm", "setuptools-scm", "vcs-versioning", "versioningit"),
    *("setuptools-git-versioning", "scikit-build", "dynamic-metadata", "jupyter-packaging"),
)
_CALLING_TABLES_OF_HATCH = ("version", "build", "metadata")
_OBJECT_RE = re.compile(r"[\w.]+:[\w.]+")
_CALL_RE = re.compile(r"([\w.]+):([\w.]+)\s*(\([^)]+\))?")  # as the tool itself reads it

_GIT_COMMANDS = frozenset(
    {
        *("fsmonitor", "sshcommand", "gitproxy", "editor", "pager", "askpass", "hookspath"),
        *("textconv", "command", "clean", "smudge", "process", "driver", "external", "helper"),
        *("program", "uploadpack", "receivepack"),
    }
)
_GIT_SETTING_RE = re.compile(
    r"^(?:[ \t]*+\[[^\]\n]*+\])?[ \t]*+(\w+)[ \t]*+=[ \t]*+(.+)$", re.MULTILINE
)
_QUOTE_RE = re.compile(r'(?<!\\)"')
_GIT_FOLDER_RE = re.compile(rb"gitdir:[ \t]*+([^\r\n]++)")
# With one of these beside "HEAD", git takes a folder for a repository.
_GIT_FILES = ("config", "config.worktree", "commondir")
_OTHER_REPOSITORIES = (".hg", ".jj")
# In the settings of Mercurial, commands and extensions have names of their own.
_HG_SETTING_RE = re.compile(r"^([^=\s\[#;%][^=\n]*+)=[ \t]*+(\S.*)$", re.MULTILINE)
_HG_FILES = ("hgrc", "hgrc-not-shared")


@dataclass(frozen=True, slots=True)
class SettingCode:
    """Code that stands in a file with settings."""

    what: str  # what makes it run
    source: str  # the archive path of the file
    key: str  # the name of the setting
    code: str


@dataclass(frozen=True, slots=True)
class NamedObject:
    """``module:function``, or a module whose functions are called."""

    name: str
    folder: str | None = None  # where the module is, if the settings say so


def tables_that_call(settings: Mapping[str, Any]) -> list[object]:
    """The parts of ``pyproject.toml`` in which a tool looks for something to run."""
    tools = settings.get("tool")
    tools = tools if isinstance(tools, dict) else {}
    hatch = tools.get("hatch")
    return [
        *(tools[name] for name in _CALLING_TOOLS if name in tools),
        *tables_of_hatch(hatch if isinstance(hatch, dict) else {}),
    ]


def tables_of_hatch(settings: Mapping[str, Any]) -> list[object]:
    return [settings[name] for name in _CALLING_TABLES_OF_HATCH if name in settings]


def objects_in(table: object) -> Iterator[NamedObject]:
    """The functions and modules that a table names."""
    for _, value in _values_below(table):
        if isinstance(value, str) and _OBJECT_RE.fullmatch(value):
            yield NamedObject(value)
        elif isinstance(value, dict):
            module = value.get("provider", value.get("module"))
            folder = value.get("provider-path", value.get("module-dir", value.get("path")))
            name = value.get("value")
            if isinstance(module, str):
                yield NamedObject(
                    f"{module}:{name}" if isinstance(name, str) else module,
                    folder if isinstance(folder, str) else None,
                )


def commands_in(table: object, source: str) -> Iterator[SettingCode]:
    """The commands that a table holds, such as ``describe_command``."""
    for key, value in _values_below(table):
        if not key.endswith(("command", "commands")):
            continue
        is_one = isinstance(value, str) or not key.endswith("s")
        for command in [value] if is_one else value if isinstance(value, list) else ():
            if command and isinstance(command, str | list):
                yield SettingCode("command in the settings", source, key, _starts(command))


def call_in(getter: str, source: str) -> SettingCode | None:
    """``module:function(arguments)``, with which pdm gets a version."""
    match = _CALL_RE.match(getter)
    if match is None:
        return None
    module, function, arguments = match.groups()
    code = f"import {module}\n{module}.{function}{arguments or '()'}\n"
    return SettingCode("pdm version", source, "getter", code)


def _values_below(table: object) -> Iterator[tuple[str, object]]:
    """Every value however deep it is in the table, with the name of its setting."""
    pending: list[tuple[str, object]] = [("", table)]
    while pending:
        key, value = pending.pop()
        yield key, value
        if isinstance(value, dict):
            pending += value.items()
        elif isinstance(value, list):
            pending += (("", item) for item in value)


def _starts(command: str | list[str]) -> str:
    in_shell = ", shell=True" if isinstance(command, str) else ""
    return f"import subprocess\nsubprocess.run({command!r}{in_shell})\n"


# Repositories


def repositories(files: PythonFiles, named: frozenset[str]) -> list[str]:
    """The folders in a source distribution with the settings of a repository.

    Only that at the top counts, where tools call git, and those in a folder of which the settings
    of a tool have the name (``named``). Programs that work with git have others as test data.
    """
    found: dict[str, None] = {}
    paths = files.paths()
    tops = {"", *files.existing(named)}
    for path in paths:
        folder, name = posixpath.split(path)
        name = name.casefold()
        if name == ".git" and folder in tops:
            found.update(dict.fromkeys(files.existing([path])))  # a link to a folder
            for copy in files.copies(path):
                if match := _GIT_FOLDER_RE.match(file_bytes(copy) or b""):
                    target = match[1].decode("utf-8", "replace").strip().replace("\\", "/")
                    found.update(dict.fromkeys(files.existing([posixpath.join(folder, target)])))
        elif name in _GIT_FILES or name == "head":
            above, last = posixpath.split(folder)
            is_named = last.casefold() == ".git" and above in tops
            if is_named or (folder in tops and _is_repository(files, folder)):
                found[folder] = None
    others = (posixpath.join(top, name) for top in tops for name in _OTHER_REPOSITORIES)
    found.update(dict.fromkeys(files.existing(others)))
    return sorted(found)


def _is_repository(files: PythonFiles, folder: str) -> bool:
    def has(name: str) -> bool:
        return files.spelled(posixpath.join(folder, name)) is not None

    return has("HEAD") and any(map(has, _GIT_FILES))


def commands_of_repository(files: PythonFiles, repository: str) -> Iterator[SettingCode]:
    for name in (*_GIT_FILES[:2], *_HG_FILES):
        setting = _HG_SETTING_RE if name in _HG_FILES else _GIT_SETTING_RE
        for copy in files.copies(posixpath.join(repository, name)):
            text = (file_bytes(copy) or b"").decode("utf-8", "replace")
            for match in setting.finditer(text):
                key = match[1].strip()
                command = _QUOTE_RE.sub("", match[2]).replace('\\"', '"').strip()
                if command and (setting is _HG_SETTING_RE or key.lower() in _GIT_COMMANDS):
                    yield SettingCode("repository settings", copy.path, key, _starts(command))
