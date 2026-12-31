"""Which files a Python file names, and which of them it runs.

``exec(open("version.py").read())`` runs another file of the package, whatever its name says it is.
Often only the end of a path is in the code, after something like
``os.path.dirname(os.path.abspath(__file__))``, so paths are given without the folder they start in.

``read_by`` knows the usual ways to write this, and only answers if nothing else can be meant: the
call then needs no report of its own, as the file is analysed instead. ``named`` leans the other
way: it has everything that could be the name of a file.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass

from tree_sitter import Node

from .py_strings import PythonCode, StringFolder, operands_of

MAX_PATH_CHARS = 4096  # archives with a longer path are not read
_MAX_DEPTH = 10
_MAX_ABOVE = 100  # blocks in which a file may be open
_MAX_NODES = 200  # of an expression that says where a path starts
_OPENERS = frozenset({"builtins.open", "io.open", "codecs.open"})
_PATH_TYPES = frozenset(
    {"Path", "PurePath", "PosixPath", "PurePosixPath", "WindowsPath", "PureWindowsPath"}
)
# Functions and methods that give back the path they are given, or the same in another form.
_SAME_PATH = _PATH_TYPES | {"str", "fspath", "abspath", "realpath", "normpath"}
_SAME_PATH_METHODS = frozenset({"resolve", "absolute", "as_posix"})
JOINING = _PATH_TYPES | {"join", "joinpath"}
# What an expression may consist of that gives a folder of the package.
_FOLDERS = _SAME_PATH | _SAME_PATH_METHODS | {"join", "joinpath", "dirname", "getcwd", "cwd"}
_FOLDER_PARTS = _FOLDERS | {"os", "path", "pathlib", "parent", "parents"}
_PATH_MODULES = frozenset({"os", "posixpath", "ntpath", "pathlib", "io", "codecs", "builtins"})
_STARTS = frozenset({"__file__", "getcwd", "cwd"})
_PLACEHOLDER_RE = re.compile(r"%[a-z]|\{[^{}]*+\}|\N{OBJECT REPLACEMENT CHARACTER}")
_ABSOLUTE_RE = re.compile(r"[/\\~]|[A-Za-z]:")
_NO_PATH_RE = re.compile(r"[\n\0*?\"<>|]")


@dataclass(frozen=True, slots=True)
class FileRun:
    """A call that runs what is in one file of the package."""

    function: str  # the known name of what runs it
    path: str
    line: int
    excerpt: str


@dataclass(frozen=True, slots=True)
class _Opened:
    """``with open(...) as name``"""

    code: PythonCode
    value: Node
    first: int
    last: int


Functions = Callable[[PythonCode, Node], tuple[set[str], bool]]


class FilePaths:
    """The paths in one file."""

    def __init__(self, strings: StringFolder, functions: Functions) -> None:
        self.named: set[str] = set()
        self._strings = strings
        self._functions = functions
        self._opened: dict[str, list[_Opened]] = {}
        self._rebound: set[str] = set()
        self._joined: list[tuple[PythonCode, Node]] = []

    # What the walk tells

    def text(self, text: str) -> None:
        """A string, which can be the name of a file or end with one."""
        # "%d" can stand for something else, but a file can also be called just that.
        for name in (text, _PLACEHOLDER_RE.split(text[-MAX_PATH_CHARS:])[-1]):
            if 0 < len(name) <= MAX_PATH_CHARS and not _NO_PATH_RE.search(name):
                self.named.add(name)

    def word(self, word: str) -> str:
        """A word of a command, which can be the path of a script. Gives what is known of it."""
        end = _PLACEHOLDER_RE.split(word)[-1]
        path = word if end == word else end.lstrip("/")
        self.text(path)
        return path

    def end_of(self, code: PythonCode, node: Node) -> str:
        """The last part of the path that an expression gives, as far as the code shows it."""
        return self._end_of(code, node, 0)[0]

    def joined(self, code: PythonCode, node: Node) -> None:
        """An expression that can put a path together."""
        self._joined.append((code, node))

    def opened(self, code: PythonCode, name: str, value: Node, block: Node) -> None:
        first, last = block.start_point[0], block.end_point[0]
        self._opened.setdefault(name, []).append(_Opened(code, value, first, last))

    def imported(self, name: str, module: Sequence[str]) -> None:
        """``name`` is what the file calls ``module``, or something that it takes from there."""
        if module[0] not in _PATH_MODULES:
            self._rebound.add(name)

    def leave_open(self, name: str) -> None:
        """The name can be given anything, in some other way than by "with" or a plain "="."""
        self._rebound.add(name)

    # What follows from it, once all strings are known

    def close(self) -> Iterator[tuple[PythonCode, Node, str]]:
        """Every path that is put together, with "/" in front if that is not its beginning."""
        for code, node in self._joined:
            path, start = self._end_of(code, node, 0)
            if path:
                self.named.add(path)
                yield code, node, path if start is None else f"/{path}"

    def read_by(self, code: PythonCode, node: Node, depth: int = 0) -> str | None:
        """The end of the path of the file whose whole text the expression gives."""
        if depth > _MAX_DEPTH:
            return None
        if node.type == "parenthesized_expression" and node.named_child_count == 1:
            return self.read_by(code, node.named_children[0], depth + 1)
        if node.type == "identifier":
            bound = self._strings.bound_to(code.name(node))
            return None if bound is None else self.read_by(*bound, depth + 1)
        if node.type != "call":
            return None
        function = node.child_by_field_name("function")
        given = _arguments(node)
        if self._is_replaced(code, function):
            return None
        if function.type != "attribute":
            is_compile = self._is_one_of(code, function, {"builtins.compile"})
            return self.read_by(code, given[0], depth + 1) if is_compile and given else None
        method = code.name(function.child_by_field_name("attribute"))
        base = function.child_by_field_name("object")
        if method in ("read_text", "read_bytes"):
            return self._path(code, base)
        if method == "read" and not given:
            return self._path_of_file(code, base)
        return None

    def _path_of_file(self, code: PythonCode, node: Node) -> str | None:
        """The path with which a file object was opened."""
        if node.type == "parenthesized_expression" and node.named_child_count == 1:
            node = node.named_children[0]
        if node.type == "identifier":
            row = node.start_point[0]
            around = [
                found
                for found in self._opened_above(code.name(node), row)
                if found.code is code and row <= found.last
            ]
            if around:
                last = max(found.first for found in around)
                nearest = [found.value for found in around if found.first == last]
                if self._is_given(code.name(node)) or len(nearest) > 1:
                    return None
                return self._path_of_file(code, nearest[0])
            bound = self._strings.bound_to(code.name(node))
            if bound is None or bound[1].type != "call":
                return None
            code, node = bound
        if node.type != "call":
            return None
        function = node.child_by_field_name("function")
        given = _arguments(node)
        if self._is_replaced(code, function):
            return None
        if self._is_one_of(code, function, _OPENERS):
            return self._path(code, given[0]) if given else None
        if function.type != "attribute":
            return None
        is_open = code.name(function.child_by_field_name("attribute")) == "open"
        base = function.child_by_field_name("object")
        return self._path(code, base) if is_open else None

    def _opened_above(self, name: str, row: int) -> list[_Opened]:
        """The last few that start before the row. The walk goes through a file from its start."""
        opened = self._opened.get(name, [])
        end = bisect_right(opened, row, key=lambda found: found.first)
        return opened[max(end - _MAX_ABOVE, 0) : end]

    def _is_given(self, name: str) -> bool:
        return name in self._rebound or self._strings.is_bound(name)

    def _is_replaced(self, code: PythonCode, function: Node) -> bool:
        """Whether the file has a function of its own with the name of the one that is called. A
        method called "read" is common, and nothing can change that of a file."""
        if function.type != "attribute":
            return self._is_given(_last_name(code, function))
        return self._strings.is_bound(f".{_last_name(code, function)}")

    def _is_one_of(self, code: PythonCode, function: Node, names: set[str] | frozenset) -> bool:
        found, is_certain = self._functions(code, function)
        while function.type == "attribute":
            function = function.child_by_field_name("object")
        if function.type != "identifier":
            return False  # "open if x else y" is only sometimes what it is found to be
        return is_certain and bool(found) and found <= names

    def _path(self, code: PythonCode, node: Node) -> str | None:
        """The end of a path that cannot lead out of the package without saying so."""
        path, start = self._end_of(code, node, 0)
        is_inside = not _ABSOLUTE_RE.match(path) if start is None else self._is_folder(*start)
        return path if path and is_inside else None

    def _end_of(
        self, code: PythonCode, node: Node, depth: int
    ) -> tuple[str, tuple[PythonCode, Node] | None]:
        """The end of the path that is in the code, and the expression in front of it, if any."""
        constant = self._strings.fold(code, node).only
        if constant is not None:
            is_path = isinstance(constant.value, str) and len(constant.value) <= MAX_PATH_CHARS
            return (constant.value if is_path else ""), None
        if depth > _MAX_DEPTH:
            return "", (code, node)
        if node.type == "parenthesized_expression" and node.named_child_count == 1:
            return self._end_of(code, node.named_children[0], depth + 1)
        if node.type == "identifier":
            bound = self._strings.bound_to(code.name(node))
            return ("", (code, node)) if bound is None else self._end_of(*bound, depth + 1)
        if node.type == "string":
            return self._end_of_template(code, node)
        pieces, is_text = self._pieces(code, node)
        end = ""
        for piece in reversed(pieces):
            path, start = self._end_of(code, piece, depth + 1)
            if path and piece is not pieces[0]:
                if is_text:
                    path = path.lstrip("/")
                elif _ABSOLUTE_RE.match(path):
                    return path, None  # what is in front of it does not count
            if path:
                end = f"{path.rstrip('/')}/{end}" if end else path
            if start is not None or not path:
                return end, start or (code, piece)
        return end, None if pieces else (code, node)

    def _pieces(self, code: PythonCode, node: Node) -> tuple[Sequence[Node], bool]:
        """The parts of a path that an expression joins, and whether it does so as plain text."""
        if node.type == "binary_operator":
            symbol = code.text(node.child_by_field_name("operator"))
            sides = [node.child_by_field_name(side) for side in ("left", "right")]
            if symbol == "/":
                return sides, False
            right = self._strings.fold(code, sides[1]).only if symbol == "+" else None
            return (sides if right and right.text.startswith("/") else ()), True
        if node.type != "call":
            return (), False
        function = node.child_by_field_name("function")
        given = _arguments(node)
        name = _last_name(code, function)
        if self._is_replaced(code, function):
            return (), False
        base = function.child_by_field_name("object") if function.type == "attribute" else None
        if name in _SAME_PATH_METHODS and base is not None:
            return (base,), False
        if name == "joinpath" and base is not None:
            return (base, *given), False
        # "".join() and "/".join() are methods of a string, and are given a list.
        is_path = name in _SAME_PATH and len(given) == 1
        return (given if is_path or (name in JOINING and len(given) > 1) else ()), False

    def _end_of_template(
        self, code: PythonCode, node: Node
    ) -> tuple[str, tuple[PythonCode, Node] | None]:
        """``f"{folder}/version.py"``"""
        inside = [c for c in node.named_children if c.type in ("interpolation", "string_content")]
        if len(inside) != 2 or [c.type for c in inside] != ["interpolation", "string_content"]:
            return "", (code, node)
        end = code.text(inside[1])
        start = inside[0].child_by_field_name("expression")
        is_plain = end.startswith("/") and "\\" not in end and "{" not in end
        return (end.lstrip("/") if is_plain else ""), (code, start or node)

    def _text(self, code: PythonCode, node: Node) -> str | None:
        constant = self._strings.fold(code, node).only
        return constant.value if constant and isinstance(constant.value, str) else None

    def _is_folder(self, code: PythonCode, node: Node, depth: int = 0) -> bool:
        """Whether an expression gives the folder of the file or one near it."""
        if depth > _MAX_DEPTH:
            return False
        starts_here = False
        pending = [(code, node)]
        for _ in range(_MAX_NODES):
            if not pending:
                return starts_here
            code, node = pending.pop()
            if node.type in ("identifier", "attribute"):
                is_attribute = node.type == "attribute"
                if is_attribute:
                    pending.append((code, node.child_by_field_name("object")))
                    node = node.child_by_field_name("attribute")
                name = code.name(node)
                is_given = self._is_given(f".{name}" if is_attribute else name)
                starts_here |= name in _STARTS
                is_known = name in _FOLDER_PARTS or name in _STARTS
                if not is_known or is_given:
                    bound = self._strings.bound_to(name)
                    if bound is None:
                        return False
                    pending.append(bound)
            elif node.type in ("call", "argument_list", "subscript", "parenthesized_expression"):
                pending += [(code, child) for child in node.named_children]
            elif node.type == "binary_operator":
                left, right = (node.child_by_field_name(side) for side in ("left", "right"))
                is_text = code.text(node.child_by_field_name("operator")) == "+"
                if is_text and (self._text(code, right) or "").startswith("/"):
                    # Only behind a folder is "/name" not a path from the root.
                    if not self._is_folder(code, left, depth + 1):
                        return False
                    starts_here = True
                else:
                    pending += [(code, left), (code, right)]
            elif node.type == "string":
                text = self._text(code, node)
                if text is None or _ABSOLUTE_RE.match(text):
                    return False
            elif node.type not in ("integer", "comment"):
                return False
        return False


def _arguments(call: Node) -> list[Node]:
    arguments = call.child_by_field_name("arguments")
    if arguments is None or arguments.type != "argument_list":
        return []
    given = operands_of(arguments)
    # With ``*rest`` or ``**rest`` nobody knows what is where.
    if any(node.type in ("list_splat", "dictionary_splat") for node in given):
        return []
    return [node for node in given if node.type != "keyword_argument"]


def _last_name(code: PythonCode, function: Node) -> str:
    if function.type == "attribute":
        function = function.child_by_field_name("attribute")
    return code.name(function) if function.type == "identifier" else ""
