"""Files in other languages that the build of a Python package uses.

CMake, Meson, Cargo and make read files of their own, and a ``setup.py`` can start a shell script.
Any of these can run any command, and none is analysed as code here. Two things can still be told:
that the build hands over to such a tool, and that a file it uses holds a command that downloads
something, which looks much the same in all of these languages.
"""

from __future__ import annotations

import codecs
import posixpath
import re
from collections.abc import Iterable, Iterator

from ..deadline import Deadline
from ..models import ArchiveFile
from .patterns import download_commands, has_fetch_command
from .py_source import file_bytes
from .python_files import PythonFiles
from .schema import KIND_PY_FETCH_COMMAND, KIND_PY_REMOTE_CODE, Capability, Observation
from .syntax_tree import in_time

# Backends that build with Python alone, or with files of the package that are followed.
PYTHON_BACKENDS = frozenset(
    {
        *("setuptools.build_meta", "hatchling.build", "pdm.backend", "uv_build"),
        *("flit_core.buildapi", "flit.buildapi"),
        *("poetry.core.masonry.api", "poetry.masonry.api"),
    }
)
# Those that never run "setup.py". Any backend that is not known may use setuptools underneath.
NATIVE_BACKENDS = frozenset({"maturin", "mesonpy", "scikit_build_core.build"})
# Programs in other languages that code can start by their path.
OTHER_SCRIPTS = (".sh", ".bash", ".bat", ".cmd", ".ps1", ".js", ".cjs", ".mjs", ".pl", ".rb")

# What each tool reads, by the programs that start it and the Python modules that hand over to it.
_FILES_OF_TOOLS: tuple[tuple[frozenset[str], str], ...] = (
    (
        frozenset({"make", "gmake", "nmake", "mingw32-make", "ninja"}),
        r"(?:gnu)?makefile(?:\.[\w.-]+)?|[^/]+\.(?:mk|mak|ninja)",
    ),
    (
        frozenset(
            {
                *("cmake", "ctest", "scikit_build_core", "skbuild", "cmake_build_extension"),
                "py_build_cmake",
            }
        ),
        r"cmakelists\.txt|[^/]+\.cmake",
    ),
    (frozenset({"meson", "mesonpy", "mesonbuild"}), r"meson\.build"),
    # A build script can have any name, and macros run while the code that uses them is compiled.
    (frozenset({"cargo", "maturin", "setuptools_rust"}), r"[^/]+\.rs"),
    (frozenset({"scons"}), r"sconstruct|sconscript"),
    (frozenset({"autoreconf", "autoconf", "automake"}), r"configure\.(?:ac|in)|makefile\.am"),
)
BUILD_TOOLS = frozenset().union(*(names for names, _ in _FILES_OF_TOOLS))
_FILE_RES = tuple(
    (names, re.compile(rf"(?:.*/)?(?:{pattern})\Z", re.IGNORECASE))
    for names, pattern in _FILES_OF_TOOLS
)
_STARTS_TOOL_RE = re.compile(
    r"(?:^|[\"'`(;&|])[ \t]*+(?:[\w./\\-]*[/\\])?("
    + "|".join(sorted(map(re.escape, BUILD_TOOLS), key=len, reverse=True))
    + r")(?:\.exe)?(?=[\s\"'`)]|$)",
    re.IGNORECASE | re.MULTILINE,
)
# What these are given to run needs no extension.
_INTERPRETERS = frozenset(
    {
        *("sh", "bash", "dash", "ash", "zsh", "ksh", "csh", "tcsh", "fish", "pwsh", "powershell"),
        *("perl", "ruby", "node", "php", "lua", "tclsh", "expect"),
    }
)
# "sh tools/prepare", also as a list of words, "sh < file" and ". file". The option "-o" has a word
# of its own. A match without a script is one as well: the options of one shell would else be read
# again for each word in them that is the name of a shell.
_GIVEN_TO_SHELL_RE = re.compile(
    r"(?:(?:^|[\s\"'/(;&|])(?:source|"
    + "|".join(sorted(_INTERPRETERS))
    + r")(?:\.exe)?[\"']?[\s,]++"
    r"|(?:^|[\n\"'(;&|])[ \t]*+\.[ \t]++)"
    r"(?:[\"']?-(?:[\w-]*o[\"']?[\s,]++[\"']?\w++|[\w-]++)[\"']?[\s,]++)*+"
    r"(?:<[ \t]*+)?[\"']?([^\s;&|()<>\"'`,]*+)"
)
# "./prepare" at the start of a command. A shell runs it if its first line names nothing else.
_STARTED_RE = re.compile(r"(?:^|[\n;&|(])[ \t]*+((?:\.|\{\})/[^\s;&|()<>\"'`,]++)")
_PATH_RE = re.compile(r"[\w./\\-]+")
_MAX_EXCERPT = 160
# A command goes on in the next line after one of these, or if that line starts with "|".
_GOES_ON = ("\\", "|", "`", "^")


def tool_called(program: str) -> str:
    """The name of the build tool that this word of a command starts, or ""."""
    name = _name_of(program)
    return name if name in BUILD_TOOLS else ""


def is_interpreter(program: str) -> bool:
    """Whether this word of a command starts a shell or the like, but not Python."""
    return _name_of(program) in _INTERPRETERS


def awaits_script(command: str) -> bool:
    """Whether the script of a shell would be the next word after these."""
    return "\0" in _GIVEN_TO_SHELL_RE.findall(f"{command} \0")


def _name_of(program: str) -> str:
    return re.split(r"[/\\\\]", program.strip())[-1].lower().removesuffix(".exe")


def given_to_shell(command: str) -> list[str]:
    """The paths of scripts that a command, or a text that holds some, starts a shell with."""
    return [script_path(word) for word in _GIVEN_TO_SHELL_RE.findall(command) if word]


def started_by_path(command: str) -> list[str]:
    """The paths of programs of the package that a command starts."""
    return _STARTED_RE.findall(command)


def script_path(word: str) -> str:
    """The command can change to another folder first, so that a bare name can be in any."""
    return word if "/" in word or "\\" in word else f"./{word}"


def used_files(
    files: PythonFiles, tools: Iterable[str], scripts: Iterable[str], deadline: Deadline
) -> list[str]:
    """The scripts, what the tools read, and the scripts and tools that these files name in turn.

    Which of its files a tool gets to depends on the machine, so all of them count. So do those of
    every tool if one is not known.
    """
    found: dict[str, None] = {}
    pending: list[str] = []
    started: set[str] = set()

    def start(tool: str) -> None:
        if tool in started:
            return
        started.add(tool)
        for names, pattern in _FILE_RES:
            if tool in names or tool not in BUILD_TOOLS:
                add(path for path in files.paths() if pattern.match(path))

    def add(paths: Iterable[str]) -> None:
        for path in paths:
            if path not in found:
                found[path] = None
                pending.append(path)

    add(scripts)
    for tool in tools:
        start(tool)
    while pending:
        deadline.check()
        path = pending.pop()
        for copy in files.copies(path):
            text = _text_of(copy)
            for tool in {name.lower() for name in _STARTS_TOOL_RE.findall(text)}:
                start(tool)
            words = {
                word for word in _PATH_RE.findall(text) if word.lower().endswith(OTHER_SCRIPTS)
            }
            words.update(given_to_shell(text), started_by_path(text))
            for word in in_time(sorted(words), deadline):
                add(files.named(word, posixpath.dirname(path)))
    return list(found)


def downloads_in(
    files: PythonFiles, paths: Iterable[str], deadline: Deadline
) -> Iterator[Observation]:
    """Commands that download something, in files that a build or the start of Python uses."""
    for path in paths:
        for copy in files.copies(path):
            for number, line in in_time(_commands(_text_of(copy)), deadline):
                if download_commands(line):
                    kind, capability = KIND_PY_REMOTE_CODE, Capability.REMOTE_CODE
                elif has_fetch_command(line):
                    kind, capability = KIND_PY_FETCH_COMMAND, Capability.NETWORK
                else:
                    continue
                excerpt = line.strip()[:_MAX_EXCERPT]
                yield Observation(kind, copy.path, number, excerpt, capability=capability)


def _text_of(file: ArchiveFile) -> str:
    raw = file_bytes(file) or b""
    # PowerShell also runs scripts in UTF-16.
    codec = "utf-16" if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)) else "utf-8"
    return raw.decode(codec, "replace")


def _commands(text: str) -> Iterator[tuple[int, str]]:
    """The lines with their numbers. A command that takes more than one is given as one."""
    parts: list[str] = []
    first = 0
    for number, line in enumerate(text.splitlines(), 1):
        if parts and not (parts[-1].endswith(_GOES_ON) or line.lstrip().startswith("|")):
            yield first, " ".join(part.rstrip("\\`^") for part in parts)
            parts = []
        if not parts:
            first = number
        parts.append(line.rstrip())
    if parts:
        yield first, " ".join(part.rstrip("\\`^") for part in parts)
