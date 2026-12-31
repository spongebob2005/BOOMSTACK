"""Take the commands out of ``binding.gyp`` and the files that it includes, as text.

``node-gyp`` runs commands while it only reads these files, for each ``<!(command)`` in a string,
and others when it builds. npm starts it by itself for a package with a ``binding.gyp`` and no
install script, so a command in there is an install script under another name.

A gyp file is a Python expression made of plain values. Python evaluates it, and the conditions in
it, so an expression that does more than that is reported as code that was not read.

A variable stands for every value that any of the files gives it: which one counts depends on the
system.
"""

from __future__ import annotations

import posixpath
import re
import shlex
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from itertools import islice

from tree_sitter import Node

from ..deadline import Deadline
from .package_files import PackageFiles
from .py_ast import parse_python
from .py_strings import PythonCode, decode_escapes
from .shell_words import inner_commands
from .syntax_tree import STEPS_PER_CHECK, Excerpts, in_time

GYP_FILE = "binding.gyp"
_SUFFIXES = (".gyp", ".gypi")
# "<!(x)" and "<!@(x)", also with ">" and "^" for the later passes over the file. With a name in
# between, as in "<!pymod_do_main(x)", x is a Python module.
_COMMAND_RE = re.compile(r"[<>^]!@?([\w.-]*)\(")
_WRITTEN_RE = re.compile(r"[<>^]\|\(")  # "<|(file line line)" writes a file
_VARIABLE_RE = re.compile(r"[<>^]@?\(\s*+([\w.-]{1,200})\s*+\)")
_PARENTHESIS_RE = re.compile(r"[()]")
_MARKS = "%+=?!/"  # at the end of a name: how a value is merged with others
# What stands for a file that a rule is used on.
_RULE_INPUT = "RULE_INPUT_PATH"
# Set by node-gyp and gyp.
_GIVEN = {"module_root_dir": ".", "DEPTH": ".", "python": "python"}
_RUNS = frozenset({"action", "CommandLine"})
_SETS_PROGRAMS = "make_global_settings"
# In a flag, these start a command of the shell that runs the compiler, or of make.
_SHELL_RE = re.compile(r"[;&|`]|\$\(shell\b")
_SIGNS = (_COMMAND_RE, _WRITTEN_RE, _VARIABLE_RE, _SHELL_RE)
_FILTERS = ("include", "exclude")  # ['exclude', 'a|b'] has a pattern for names of files
_PATTERN = "a pattern"
# In a command of the build, "$(Name)" is a variable of make or of Visual Studio.
_BUILD_VARIABLE_RE = re.compile(r"\$\((\w++)\)")
_OTHER_FILES = frozenset({"includes", "dependencies"})
_ASKS_PACKAGE_RE = re.compile(r"[<>^]!")
_PLAIN = frozenset(
    {"module", "expression_statement", "parenthesized_expression", "comment", "ERROR"}
    | {"dictionary", "pair", "list", "tuple", "string", "concatenated_string", "expression_list"}
    | {"string_start", "string_content", "string_end", "escape_sequence", "escape_interpolation"}
    | {"integer", "float", "true", "false", "none"}
    | {"unary_operator", "binary_operator", "boolean_operator", "not_operator"}
)
_STRINGS = frozenset({"string", "concatenated_string"})
_QUOTED_RE = re.compile(r"'([^'\n]*+)'|\"([^\"\n]*+)\"")
# Conditions compare names and texts. Whoever wants more from an expression without functions has to
# go through the attributes of some value.
_ATTRIBUTE_RE = re.compile(
    r"\.\s*+(?!(?:endswith|startswith|lower|upper|strip|split|find|count|replace)\b)[^\W\d]"
)

_EXPRESSION = "an expression that Python works out"

_MAX_VALUES = 100  # of one variable that are tried
_MAX_NESTING = 5  # of variables in the values of others
_MAX_COMMANDS = 50  # in one string
_MAX_EXPANDED = 20_000  # characters of one string with its variables replaced
_MAX_EXPANDED_IN_ALL = 5_000_000


@dataclass(frozen=True, slots=True)
class GypCommand:
    path: str  # of the archive
    line: int
    excerpt: str
    folder: str  # that it runs in
    text: str


@dataclass(frozen=True, slots=True)
class NotRead:
    path: str
    line: int
    excerpt: str
    why: str


@dataclass(slots=True)
class _File:
    path: str
    folder: str
    strings: list[tuple[int, str]] = field(default_factory=list)  # with the row
    commands: list[tuple[int, str]] = field(default_factory=list)  # whole ones
    others: list[str] = field(default_factory=list)  # files that it asks for
    not_read: list[tuple[int, str]] = field(default_factory=list)
    excerpts: Excerpts = field(default_factory=lambda: Excerpts(""))


def gyp_commands(
    files: PackageFiles, folder: str, deadline: Deadline
) -> Iterator[GypCommand | NotRead]:
    """The commands in the ``binding.gyp`` of a folder, and in all files that it leads to."""
    values: defaultdict[str, list[str]] = defaultdict(list)
    read: list[_File] = []
    seen: set[str] = set()
    pending = [path for path in [files.lookup(f"{folder}/{GYP_FILE}")] if path]
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        seen.add(path)
        for copy in files.copies(path):
            deadline.check()
            found = _File(copy.path, posixpath.dirname(path))
            read.append(found)
            if not copy.runnable:
                found.not_read.append((-1, path))
                continue
            _read(copy.source(), found, values, deadline)
            pending += _files_named(found, files, folder)
    expansion = _Expansion(values)
    for found in read:
        for row, why in found.not_read:
            yield NotRead(found.path, row + 1, found.excerpts[row], why)
        for row, text in in_time(_all_commands(found, expansion), deadline):
            place = (found.path, row + 1, found.excerpts[row])
            yield (
                NotRead(*place, _EXPRESSION)
                if text is None
                else GypCommand(*place, found.folder, text)
            )
    if expansion.is_cut_off:
        yield NotRead(read[0].path, 0, "", "more variables than are followed")


def _files_named(found: _File, files: PackageFiles, root: str) -> Iterator[str]:
    for text in found.others:
        # "other.gyp:target#toolset"
        name = _VARIABLE_RE.sub("$", text.partition(":")[0])
        if "$" in name:
            yield from files.called(posixpath.basename(name))
        elif path := files.inside(found.folder, name):
            yield from filter(None, [files.lookup(path)])
        if _ASKS_PACKAGE_RE.search(text):  # for the path of a file, mostly in a dependency
            for suffix in _SUFFIXES:
                yield from files.matching(f"{root}/node_modules/", suffix)


def _read(text: str, found: _File, values: defaultdict[str, list[str]], deadline: Deadline) -> None:
    code = parse_python(text, deadline)
    if code is None:
        found.not_read.append((-1, "takes too long to read"))
        return
    found.excerpts = Excerpts(text)
    if code.tree.root_node.has_error:
        found.not_read.append((code.tree.root_node.start_point.row, "has errors"))
    pending: list[tuple[Node, str]] = [(code.tree.root_node, "")]  # with the name it is given
    visited = 0
    while pending:
        node, name = pending.pop()
        visited += 1
        if visited % STEPS_PER_CHECK == 0:
            deadline.check()
        row = node.start_point.row
        if node.type in _STRINGS:
            if name != _PATTERN:
                found.strings.append((row, _value(code, node)))
            if any(part.type == "interpolation" for part in _below(node)):
                found.not_read.append((row, _EXPRESSION))
            continue
        if node.is_named and node.type not in _PLAIN:
            found.not_read.append((row, _EXPRESSION))
        if node.type == "pair":
            key, value = node.child_by_field_name("key"), node.child_by_field_name("value")
            name = _value(code, key) if key is not None and key.type in _STRINGS else ""
            name = name.rstrip(_MARKS)
            _look_at_value(code, name, value, found, values)
        elif node.type == "list":
            _look_at_list(code, name, node, found)
            first = next((c for c in node.named_children if c.type != "comment"), None)
            if first is not None and first.type == "string" and _value(code, first) in _FILTERS:
                name = _PATTERN
        pending += [(child, name) for child in reversed(node.children)]


def _look_at_value(
    code: PythonCode,
    name: str,
    value: Node | None,
    found: _File,
    values: defaultdict[str, list[str]],
) -> None:
    if value is None:
        return
    items = value.named_children if value.type in ("list", "tuple") else [value]
    texts = [_value(code, item) for item in items if item.type in _STRINGS | {"integer"}]
    if not texts:
        return
    if name in _OTHER_FILES:
        found.others += texts
    values[name].append(" ".join(texts))
    if name in _RUNS:
        is_list = value.type in ("list", "tuple")
        text = " ".join(map(_quoted, texts)) if is_list else texts[0]
        found.commands.append((value.start_point.row, text))


def _look_at_list(code: PythonCode, name: str, node: Node, found: _File) -> None:
    items = [item for item in node.named_children if item.type != "comment"]
    texts = [(item, _value(code, item)) for item in items if item.type in _STRINGS]
    if any(item.type == "dictionary" for item in items):  # ['OS=="win"', {...}, {...}]
        for item, text in texts:
            if _ATTRIBUTE_RE.search(_QUOTED_RE.sub("", text)):
                found.not_read.append((item.start_point.row, _EXPRESSION))
    elif name == _SETS_PROGRAMS and texts:  # ['CC', '/usr/bin/gcc']
        found.commands.append((node.start_point.row, texts[-1][1]))


def _below(node: Node) -> Iterator[Node]:
    for part in node.children:
        yield part
        yield from part.children


def _value(code: PythonCode, node: Node) -> str:
    """The text of a string. Python joins strings that stand side by side."""
    if node.type == "integer":
        return code.text(node)
    parts = []
    for string in node.children if node.type == "concatenated_string" else (node,):
        if string.type != "string":
            continue
        start = code.text(string.children[0]) if string.children else ""
        body = "".join(code.text(c) for c in string.children if c.type == "string_content")
        parts.append(body if "r" in start.lower() else decode_escapes(body))
    return "".join(parts)


def _quoted(word: str) -> str:
    """A word of a list. What gyp puts in for a variable can be several words."""
    return word if _VARIABLE_RE.fullmatch(word) else shlex.quote(word)


class _Expansion:
    """Puts the values of variables into texts."""

    def __init__(self, values: defaultdict[str, list[str]]) -> None:
        self._values = values
        self._left = _MAX_EXPANDED_IN_ALL
        self.is_cut_off = False

    def of(self, text: str) -> Iterator[str]:
        """The text with each value of its variables, all of them at the same place in their
        list. For a variable with fewer values it is the last one."""
        most = max((len(self._known(m[1])) for m in _VARIABLE_RE.finditer(text)), default=1)
        if most > _MAX_VALUES:
            self.is_cut_off = True
        made = dict.fromkeys(self._with(text, turn) for turn in range(min(most, _MAX_VALUES) or 1))
        yield from made

    def _known(self, name: str) -> list[str]:
        if name in _GIVEN:
            return [_GIVEN[name], *self._values.get(name, ())]
        found = self._values.get(name) or self._values.get(name.removeprefix("_"), [])
        return found or (self._values.get("sources", []) if name == _RULE_INPUT else [])

    def _with(self, text: str, turn: int) -> str:
        for _ in range(_MAX_NESTING):
            size = len(text)

            def value(match: re.Match[str]) -> str:
                nonlocal size
                known = self._known(match[1])
                new = known[min(turn, len(known) - 1)] if known else f"${match[1]}"
                size += len(new)
                if size > _MAX_EXPANDED or self._left < 0:
                    self.is_cut_off = True
                    return ""
                self._left -= len(new)
                return new

            text, count = _VARIABLE_RE.subn(value, text)
            if not count:
                break
        return text


def _all_commands(found: _File, expansion: _Expansion) -> Iterator[tuple[int, str | None]]:
    """The commands with their rows, and None for one that Python puts together."""
    for row, written in found.commands:
        for text in expansion.of(_BUILD_VARIABLE_RE.sub(r"$\1", written)):
            yield row, text
            yield from ((row, inner) for inner in _in_text(text))
    for row, written in found.strings:
        if any(sign.search(written) for sign in _SIGNS):
            for text in expansion.of(written):
                yield from ((row, command) for command in _in_text(text))


def _in_text(text: str) -> Iterator[str | None]:
    outside, end = [], 0
    for match in islice(_COMMAND_RE.finditer(text), _MAX_COMMANDS):
        content = _up_to_end(text, match.end())
        if match.start() >= end:  # not inside another one
            outside.append(text[end : match.start()])
            end = match.end() + len(content) + 1
        if match[1]:
            yield f"python -m {content.strip()}"
        elif content.lstrip().startswith("["):
            words = [first or second for first, second in _QUOTED_RE.findall(content)]
            yield " ".join(map(shlex.quote, words))
            if _QUOTED_RE.sub("", content).strip("[], \t\r\n"):
                yield None
        else:
            yield content
    written = _WRITTEN_RE.search(text)
    if written:
        yield _up_to_end(text, written.end()).strip().partition(" ")[2]
    rest = " ".join([*outside, text[end:]])
    if _SHELL_RE.search(rest):
        yield rest
        yield from (inner.removeprefix("shell ") for inner in inner_commands(rest))


def _up_to_end(text: str, start: int) -> str:
    """What is in a parenthesis that opens before ``start``."""
    depth = 1
    for match in _PARENTHESIS_RE.finditer(text, start):
        depth += 1 if match.group() == "(" else -1
        if not depth:
            return text[start : match.start()]
    return text[start:]
