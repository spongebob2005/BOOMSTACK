"""Resolve what a Python file reaches through strings.

``getattr(os, name)``, ``__import__(name)`` and ``exec(text)`` do whatever the string says. Where
it can be worked out (``py_strings``), the call is treated like the plain code that would do the
same: the module is loaded, the attribute is used, the text is read as part of the file. Where it
cannot, the call itself is reported, because then nobody can tell what it does.

One string can lead to the function that reads the next one, as in
``getattr(__import__("builtins"), "ex" + "ec")("...")``, so this goes in rounds until nothing new
turns up. Ordinary code needs two or three. Code that is not done after ``_MAX_ROUNDS`` is nested
only to be hard to follow, and is reported for that.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from itertools import pairwise
from typing import NamedTuple

from tree_sitter import Node

from ..deadline import Deadline
from .attack_signs import SIGN_CAPABILITIES, attack_signs
from .encoded import binary_payload, encoded_payload
from .known_places import PLACE_CAPABILITIES, SECRET_VARIABLES, known_places
from .other_builds import (
    awaits_script,
    given_to_shell,
    is_interpreter,
    script_path,
    started_by_path,
    tool_called,
)
from .patterns import (
    download_commands,
    has_fetch_command,
    has_send_command,
    installs_packages,
    lists_variables,
    public_ipv4_literals,
    sensitive_paths,
    startup_name,
)
from .pickles import HasModule, read_pickle
from .py_decoded import Decoded
from .py_flow import (
    ANY_MODULE,
    JUDGED_BY_CALL,
    MADE_FROM,
    RELATIVE,
    TELLING_PARTS,
    Chain,
    NameFlow,
    Use,
)
from .py_names import (
    ATTRIBUTE_METHODS,
    CAPABILITIES,
    CODE_RUNNERS,
    GETTERS,
    IMPORTERS,
    KEY_GETTERS,
    KEY_METHODS,
    KNOWN,
    SETTER_METHODS,
    SETTERS,
    STRING_MAKERS,
    TELLING_WORDS,
    UNREPORTED_MODULES,
    UPDATE_METHODS,
    VIEWS,
    plain_name,
)
from .py_paths import FilePaths
from .py_source import as_python_reads, read_source
from .py_strings import (
    Constant,
    PythonCode,
    StringFolder,
    decode_escapes,
    is_sum,
    operands_of,
    sum_operands,
    telling_words,
)
from .schema import (
    CHANGED_AND_RUN,
    KIND_ALL_VARIABLES,
    KIND_PY_DYNAMIC_CODE,
    KIND_PY_FETCH_COMMAND,
    KIND_PY_HIDDEN_NAME,
    KIND_PY_IP,
    KIND_PY_NAME,
    KIND_PY_PAYLOAD,
    KIND_PY_PUBLISH_COMMAND,
    KIND_PY_REMOTE_CODE,
    KIND_PY_REMOTE_COMMAND,
    KIND_PY_SENSITIVE_PATH,
    KIND_PY_STARTUP_NAME,
    KIND_SECRET_VARIABLE,
    Capability,
)
from .sending import sends
from .shifted import hides_shifted_code
from .syntax_tree import in_time

_MAX_ROUNDS = 10
_DETAIL_CHARS = 40
# A string can be read at any number of places, so what is done with each of them must not depend
# on its length. No name that is looked for comes near this.
_MAX_NAME_CHARS = 200
_SORTED_PARTS = sorted(TELLING_PARTS)
_JUDGED = JUDGED_BY_CALL | KEY_GETTERS.keys() | VIEWS | SETTERS
# Code runners that can be given the variables of the code.
_TAKE_NAMESPACE = CODE_RUNNERS.keys() - {"builtins.compile", "typing.ForwardRef"}
_RUN_A_FILE = frozenset({"builtins.exec", "builtins.eval", "builtins.compile"})
_LOOKUP_METHODS = KEY_METHODS | ATTRIBUTE_METHODS | SETTER_METHODS | UPDATE_METHODS
_GIVES_DICTIONARY = frozenset({"builtins.vars", "inspect.getmembers"})
# Modules that some unknown function may load, if it is given their name.
_LOADABLE = UNREPORTED_MODULES | {"subprocess", "_posixsubprocess", "ctypes"}
# Modules whose functions start a program that they are given as text or as a list. Others can be
# given an address or a number that came over the network, which is not run.
_START_PROGRAMS = frozenset(
    {
        *("os", "posix", "nt", "subprocess", "asyncio", "pty", "pexpect", "commands", "popen2"),
        *("distutils", "setuptools"),
    }
)
# After one of these, a program takes code.
_TAKES_CODE_RE = re.compile(r"-[a-z]*c|-e|--eval|-p|-(?:enc|command|encodedcommand)|/c", re.I)
# Functions and methods that give the same data in another form.
_DECODES = frozenset(name.rpartition(".")[2] for name in STRING_MAKERS) | {
    *("load", "loads", "read", "strip", "format", "replace", "BytesIO", "StringIO")
}
_COMMAND_NAMES = ("args", "cmd", "command")  # of parameters that take one
_HOLD_WORDS = frozenset(
    {"list", "tuple", "set", "list_splat", "parenthesized_expression", "argument_list"}
)
_GIVE_THEIR_PARTS = frozenset(
    {
        *("string", "concatenated_string", "interpolation", "binary_operator"),
        *("conditional_expression", "boolean_operator", "named_expression", "await"),
    }
)
_ADDING_METHODS = ("append", "extend", "insert")
_GAP = "{}"  # for what is not known of a command
_GAP_RE = re.compile(r"%(?:\(\w+\))?[a-z]|\{[^{}]*+\}")
_NAMED_PART_RE = re.compile(r"%\(\w+\)")
_MAX_DEPTH_OF_TEXT = 10
_MAX_DEPTH_OF_NAMES = 5
_WORDS_OF_OPTIONS = frozenset({"pipefail"})  # that do not start with "-"
# For all commands of a file together. Only text that is used again and again needs more.
_MAX_COMMAND_CHARS = 20_000_000
_WORD_RE = re.compile(r"[^\s;&|()<>'\"`]+")
# What can be, or give, an object that something else in the file made.
_NAMES_OBJECT = frozenset({"identifier", "attribute", "call"})
_ASKS_FOR_NAME = ("gethostbyname", "gethostbyname_ex", "getaddrinfo")
_ASKS = frozenset(f"socket.{name}" for name in _ASKS_FOR_NAME)
_READS_VARIABLE = frozenset({"os.getenv", "os.getenvb"})
_COPIES = frozenset({"dict", "copy", "deepcopy", "OrderedDict"})
# What makes text of all that it is given, or sends it, and what goes through all of it.
_GATHERS = frozenset(
    {"dumps", "dump", "str", "repr", "urlencode", "b64encode", "post", "put", "patch", "request"}
    | {"Request", "urlopen", "send", "sendall", "sendto"}
)
_GOES_THROUGH = frozenset({"items", "values"})
Report = Callable[[str, int, str, Capability], None]
UseName = Callable[[Chain, int], None]
Sign = tuple[str, str, Capability]  # kind, detail and what it says about the code
_Made = tuple[str, PythonCode, Node]  # a name with something that it is made from
_Part = tuple[PythonCode, Node]


class _Command(NamedTuple):
    """What a command does, or the part of one that a name stands for."""

    gets_something: bool = False  # from elsewhere, or sends something there
    publishes: bool = False
    tools: frozenset[str] = frozenset()  # that build something
    is_given: bool = False  # whether a shell or the like gets the words that come next
    lists_variables: bool = False


@dataclass(slots=True)
class _Site:
    """A call, or a string in brackets."""

    code: PythonCode
    node: Node
    how: Use  # what the code does with the result

    @property
    def row(self) -> int:
        return self.code.row_of(self.node)

    @property
    def result(self) -> str:
        return name_of(self.node)


@dataclass(frozen=True, slots=True)
class _InnerCode:
    """A constant that is run as code."""

    text: str
    is_read: bool  # in the encoding it names
    hidden: str = ""  # the words that putting it together keeps from a reader


@dataclass(slots=True)
class _Arguments:
    positional: list[Node] = field(default_factory=list)
    named: dict[str, Node] = field(default_factory=dict)
    has_more: bool = False  # ``*rest`` or ``**rest``: any argument can be in there

    @classmethod
    def of(cls, site: _Site) -> _Arguments:
        found = cls()
        arguments = site.node.child_by_field_name("arguments")
        if arguments is not None and arguments.type == "generator_expression":
            found.positional.append(arguments)
        if arguments is None or arguments.type != "argument_list":
            return found
        for node in operands_of(arguments):
            if node.type in ("list_splat", "dictionary_splat"):
                found.has_more = True
            elif node.type == "keyword_argument":
                name = site.code.name(node.child_by_field_name("name"))
                found.named[name] = node.child_by_field_name("value")
            elif not found.has_more:
                found.positional.append(node)
        return found

    def get(self, parameter: int | str) -> Node | None:
        if isinstance(parameter, str):
            return self.named.get(parameter)
        return self.positional[parameter] if parameter < len(self.positional) else None


def _argument(function: str, which: int | str) -> str:
    """A name for what ``function`` is given. No name in a file has spaces."""
    return f"argument {which} of {function}"


def _result(function: str) -> str:
    return f"result of {function}"


def name_of(node: Node) -> str:
    """A name for an expression that has none in the code."""
    return f"#{node.id}"


def positions(code: PythonCode, function: Node) -> dict[str, int | None]:
    """Where each parameter is, None if it takes any number of arguments."""
    parameters = function.child_by_field_name("parameters")
    found: dict[str, int | None] = {}
    for at, node in enumerate(operands_of(parameters) if parameters is not None else ()):
        takes_more = node.type
        while node is not None and node.type != "identifier":
            takes_more = node.type
            node = node.child_by_field_name("name") or next(iter(node.named_children), None)
        if node is not None:
            takes_more = takes_more in ("list_splat_pattern", "dictionary_splat_pattern")
            found[code.name(node)] = None if takes_more else at
    return found


class _Parameters:
    """Tells the parameters of functions apart. For ``NameFlow``, a name is the same everywhere."""

    def __init__(self) -> None:
        self._functions: defaultdict[tuple[int, str], list[tuple[int, int, str]]] = defaultdict(
            list
        )
        # For each of these functions, the one around it that has the same parameter.
        self._around: dict[tuple[int, str], list[int]] = {}

    def add(self, code: PythonCode, name: str, function: Node) -> str:
        """The name of its own that the parameter gets."""
        known_as = f"{name} of {function.id}"
        place = (function.start_byte, function.end_byte, known_as)
        self._functions[id(code), name].append(place)
        return known_as

    def has(self, code: PythonCode, name: str) -> bool:
        return (id(code), name) in self._functions

    def sort(self, deadline: Deadline) -> None:
        for key, functions in in_time(self._functions.items(), deadline):
            functions.sort()
            around, inside = [], []
            for at, (start, _, _) in enumerate(functions):
                while inside and functions[inside[-1]][1] <= start:
                    inside.pop()
                around.append(inside[-1] if inside else -1)
                inside.append(at)
            self._around[key] = around

    def find(self, code: PythonCode, name: str, position: int) -> str:
        """The name of the parameter that ``name`` is at this place, or ""."""
        key = (id(code), name)
        if key not in self._around:
            return ""
        functions, around = self._functions[key], self._around[key]
        at = bisect_right(functions, position, key=lambda function: function[0]) - 1
        while at >= 0 and functions[at][1] <= position:
            at = around[at]
        return functions[at][2] if at >= 0 else ""


class Lookups:
    """The calls and keys of one file, collected while its tree is walked."""

    def __init__(
        self,
        text: str,
        names: NameFlow,
        report: Report,
        chain_of: Callable[[PythonCode, Node], Chain],
        read_inner: Callable[[str, int], bool | None],
        use_name: UseName,
        repeat: Callable[[int, int], None],
        has_module: HasModule,
        deadline: Deadline,
    ) -> None:
        self._text = text
        self.names = names
        self.strings = StringFolder(self._functions, deadline)
        self.paths = FilePaths(self.strings, self._functions)
        self.decoded = Decoded(self.strings, self._functions)
        self.file_runs: dict[tuple[int, str], tuple[str, str, int]] = {}
        self._use_name = use_name
        self._repeat = repeat  # told the first row that runs a text, and any other one that does
        self._report = report
        self._chain_of = chain_of
        # Walks a text as part of the file. False if it has errors, None if it is not read.
        self._read_inner = read_inner
        self._has_module = has_module
        self._pickles: dict[bytes, str] = {}  # those that are one string in the source
        self._deadline = deadline
        self._calls: dict[Chain, list[_Site]] = {}
        self._plain_calls: dict[Chain, int] = {}  # how many of them are done with
        self._keys: list[_Site] = []
        self._built: list[tuple[PythonCode, Node]] = []
        self._checked: dict[Constant, list[Sign]] = {}  # what each shows, one sign of a kind
        self._handled: set[tuple[int, str, object]] = set()
        self._last_row = 0  # of what was handled
        self._dictionaries = {"__dict__"}  # what stands for the attributes of an object
        self.uses_own_module = False  # whose attributes are the variables of the file
        self.build_tools: dict[str, set[int]] = {}  # that commands start, with their rows
        self.shell_scripts: set[str] = set()  # paths that commands give to a shell
        self.started_files: set[str] = set()  # paths that commands start like a program
        self._texts_read: dict[str, _Command] = {}
        self._texts_given: set[str] = set()  # to a shell
        self._names_read: dict[tuple[str, bool, bool, int], _Command] = {}
        self._command_chars = _MAX_COMMAND_CHARS
        self._program_calls: set[int] = set()
        # What was looked up by a string that is not, or not only, one of the constants found.
        self._open: dict[tuple[int, str], Callable[[], None]] = {}
        self._inner_code: dict[Constant, _InnerCode] = {}
        self._inner_texts: dict[str, bool | None] = {}  # and how reading them went
        self._first_rows: dict[str, int] = {}
        self._texts: list[tuple[str, int, bool]] = []
        self._stores: list[tuple[_Site, Node, bool]] = []
        self._updates: list[tuple[PythonCode, Node]] = []
        # Calls that give back what they are given, or its dictionary, with the row.
        self.passed_on: list[tuple[str, Chain, int]] = []
        self._made: list[_Made] = []
        self._collected: list[_Made] = []  # dictionaries with a name, and each part of them
        self._gone_through: list[_Part] = []  # by a loop
        self._parameters = _Parameters()
        self._functions: set[str] = set()  # that have parameters or give back something
        self._takes_more: set[str] = set()  # those with ``*rest`` or ``**rest``
        self._parts: dict[str, list[_Part]] = {}  # of commands, by the name they are given to

    # What the walk tells

    def call(self, code: PythonCode, node: Node, function: Chain, how: Use) -> None:
        self._calls.setdefault(function, []).append(_Site(code, node, how))

    def key(self, code: PythonCode, node: Node, how: Use) -> None:
        self._keys.append(_Site(code, node, how))

    def stored(self, code: PythonCode, target: Node, value: Node, is_each: bool) -> None:
        """``target`` is a string in brackets, to which something is assigned."""
        self._stores.append((_Site(code, target, Use.BOUND), value, is_each))

    def updated(self, code: PythonCode, target: Node) -> None:
        """``target |= ...``"""
        self._updates.append((code, target))

    def built(self, code: PythonCode, node: Node) -> None:
        """An expression that can put a string together."""
        self._built.append((code, node))

    def made_from(self, name: str, code: PythonCode, value: Node | None) -> None:
        """``name`` is something that is given ``value`` and more, or a function that returns it."""
        if value is not None:
            self._made.append((name, code, value))

    def collected(self, name: str, code: PythonCode, value: Node, is_added: bool = False) -> None:
        """``name = {**value, "x": value}`` or ``name = dict(value, x=value)``

        ``is_added`` is for ``name |= value``, which does not give ``name`` to ``value``.
        """
        pending = [(value, is_added)]
        while pending:
            value, is_part = pending.pop()
            if value.type == "binary_operator":
                if value.child_by_field_name("operator").type == "|":
                    pending += [(part, True) for part in value.named_children]
                continue
            if is_part and value.type in _NAMES_OBJECT:
                self._collected.append((name, code, value))
            parts = value.named_children if value.type == "dictionary" else []
            if value.type == "call" and code.text(value.child_by_field_name("function")) == "dict":
                parts = value.child_by_field_name("arguments").named_children
            for part in parts:
                if part.type in ("pair", "keyword_argument"):
                    part = part.child_by_field_name("value")
                if part.type in _NAMES_OBJECT or part.type == "dictionary_splat":
                    self._collected.append((name, code, part))

    def defined(self, name: str, code: PythonCode, function: Node) -> None:
        """``function`` can be called by ``name``. For a class, it is its ``__init__``."""
        self._functions.add(name)
        parameters = positions(code, function)
        # The first argument of a method is not among those of a call.
        first = 1 if next(iter(parameters), "") in ("self", "cls") else 0
        for parameter, at in parameters.items():
            known_as = self._parameters.add(code, parameter, function)
            self.names.hold(known_as, (_argument(name, parameter),))
            self.names.hold(known_as, (_argument(name, "any" if at is None else at - first),))
            if at is None:
                self._takes_more.add(name)

    def is_parameter(self, code: PythonCode, name: str) -> bool:
        return self._parameters.has(code, name)

    def gives_back(self, function: str, code: PythonCode, value: Node) -> None:
        self._functions.add(function)
        self.collected(_result(function), code, value, is_added=True)

    def gone_through(self, code: PythonCode, value: Node) -> None:
        self._gone_through.append((code, value))

    def text(self, text: str, row: int, is_code: bool = True) -> None:
        """Text in the file that something may run as code."""
        self._texts.append((text, row, is_code))

    def literal(self, data: bytes, row: int) -> str:
        """What packed or compiled content a string in the source is, or ""."""
        pickle = read_pickle(data, self._has_module)
        if pickle.code:
            self.text(pickle.code, row)
            self._pickles[data] = pickle.kind
        return pickle.kind or binary_payload(data)

    # Rounds

    def resolve(self) -> None:
        try:
            for _ in range(_MAX_ROUNDS):
                self.names.spread(self._deadline)
                self.strings.start_round()
                before = len(self._handled), self.strings.is_all_open
                self._round(self._deadline)
                if before == (len(self._handled), self.strings.is_all_open):
                    break
            else:
                self._hidden(self._last_row, "nested lookups")
            self._check_built(self._deadline)
            self._find_fetched_code(self._deadline)
            self._find_gathered(self._deadline)
            self._find_names_asked_for(self._deadline)
            for code, node, path in in_time(self.paths.close(), self._deadline):
                for kind, what, capability in places_in_text(path):
                    self._report(kind, code.row_of(node), what, capability)
        finally:
            for report in self._open.values():
                report()

    def _round(self, deadline: Deadline) -> None:
        """Handle every call and key again."""
        # Only now, as the walk over the file cannot be left for another text half way.
        texts, self._texts = self._texts, []
        for text, row, is_code in in_time(texts, deadline):
            self._handled.add((0, "text", text))
            self._last_row = row
            has_no_errors = self._read(text, row)
            # Prose has errors, too, but does not name what the analysis looks for.
            is_unclear = is_code and not has_no_errors and telling_words(text)
            if has_no_errors is None or is_unclear:
                self.names.report("builtins.eval", row)
        for site, value, is_each in in_time(list(self._stores), deadline):
            base = self._chain_of(site.code, site.node.child_by_field_name("value"))
            key = site.node.child_by_field_name("subscript")
            self._store(site, base, key, value, is_each)
        for code, target in in_time(list(self._updates), deadline):
            if self.names.is_namespace(self._chain_of(code, target)):
                self.strings.leave_all_open()
        for chain, sites in in_time(list(self._calls.items()), deadline):
            functions = self.names.stands_for(chain) & _JUDGED
            if not functions and chain[-1] not in _LOOKUP_METHODS:
                # The rest is nothing that a later round can say more about.
                for site in in_time(sites[self._plain_calls.get(chain, 0) :], deadline):
                    self._unknown_call(site)
                self._plain_calls[chain] = len(sites)
                continue
            for site in in_time(list(sites), deadline):
                self._call(site, chain, functions)
        for site in in_time(list(self._keys), deadline):
            base = site.node.child_by_field_name("value")
            key = site.node.child_by_field_name("subscript")
            self._look_up_key(site, self._chain_of(site.code, base), key)

    def _is_new(self, site: _Site, function: str, value: object = "") -> bool:
        key = (site.node.id, function, value)
        if key in self._handled:
            return False
        self._handled.add(key)
        self._last_row = site.row
        return True

    def _functions(self, code: PythonCode, node: Node) -> tuple[set[str], bool]:
        chain = self._chain_of(code, node)
        return self.names.stands_for(chain), self.names.is_certain(chain)

    def _names_in(self, site: _Site, node: Node | None) -> tuple[list[Constant], bool]:
        """The names that the expression can give, and whether it can give any others."""
        folded = self.strings.fold(site.code, node)
        texts = [c for c in folded.values if isinstance(c.value, str | bytes)]
        names = [c for c in texts if len(c.value) <= _MAX_NAME_CHARS]
        return names, not folded.is_complete or len(names) < len(texts)

    def _leave(self, site: _Site, function: str, is_open: bool, report: Callable) -> None:
        """Remember whether the string is still unknown. The last round decides."""
        if is_open:
            self._open[site.node.id, function] = report
        else:
            self._open.pop((site.node.id, function), None)

    # Calls

    def _call(self, site: _Site, chain: Chain, functions: set[str]) -> None:
        arguments = _Arguments.of(site)
        for function in sorted(functions):
            if function in CODE_RUNNERS:
                self._run(site, function, arguments)
            elif function in IMPORTERS:
                self._import(site, function, arguments)
            elif function in GETTERS:
                self._get(site, function, arguments)
            elif function in KEY_GETTERS:
                position, key = KEY_GETTERS[function]
                base = None if position is None else arguments.get(position)
                looked_in = ("",) if base is None else self._chain_of(site.code, base)
                self._look_up_key(site, looked_in, arguments.get(key))
            elif function in SETTERS:
                self._set(site, self._first(site, arguments), arguments)
            elif self._is_new(site, function):
                for argument in arguments.positional:
                    given = self._chain_of(site.code, argument)
                    self.names.bind(site.result, given)
                    if function in _GIVES_DICTIONARY:
                        self._dictionaries.add(site.result)
                        given = (*given, "__dict__")
                        self.names.bind(site.result, given)
                    self.passed_on.append((site.result, given, site.row))
        if len(chain) > 1 and (arguments.positional or chain[-1] in UPDATE_METHODS):
            method = chain[-1]
            if method in KEY_METHODS:
                self._look_up_key(site, chain[:-1], arguments.positional[0])
            if method in SETTER_METHODS:
                self._set(site, chain[:-1], arguments)
            elif method in UPDATE_METHODS:
                # Also dict.update(globals(), ...)
                if self.names.can_hold_names(chain[:-1]) or (
                    self.names.is_namespace(self._first(site, arguments))
                ):
                    self.strings.leave_all_open()
            elif method in ATTRIBUTE_METHODS:
                given = arguments.positional
                looked_in = self._chain_of(site.code, given[0]) if given[1:] else chain[:-1]
                self._look_up(site, looked_in, given[min(1, len(given) - 1)], "builtins.getattr")
        if not functions:
            self._unknown_call(site)

    def _first(self, site: _Site, arguments: _Arguments) -> Chain:
        first = arguments.get(0)
        return ("",) if first is None else self._chain_of(site.code, first)

    def _set(self, site: _Site, base: Chain, arguments: _Arguments) -> None:
        """``setattr(object, name, value)`` and the methods that do the same."""
        if len(arguments.positional) > 1:
            key, value = arguments.positional[-2:]
            self._store(site, base, key, value)

    def _store(
        self, site: _Site, base: Chain, key: Node | None, value: Node, is_each: bool = False
    ) -> None:
        """A variable or an attribute, whose name is a string, is given a value."""
        names, is_open = self._names_in(site, key)
        for constant in names:
            name = plain_name(constant.text)
            if name and self._is_new(site, "=", constant):
                self.strings.bind(name, site.code, value, is_each)
                self.names.bind(name, self._chain_of(site.code, value))
        if is_open and (self.names.is_namespace(base) or self.uses_own_module):
            self.strings.leave_all_open()

    def _unknown_call(self, site: _Site) -> None:
        """A function from another file can be one that loads or looks up what it is told."""
        given = _Arguments.of(site).positional
        strings = [
            node
            for node in (*given[:1], *given[1:][-1:])
            if node.type == "string" and node.end_byte - node.start_byte <= _DETAIL_CHARS
        ]
        if not strings or not self._is_new(site, ""):
            return
        for node in strings:
            constant = self.strings.fold(site.code, node).only
            if constant is None:
                continue
            if constant.text in _LOADABLE:
                self.names.bind(site.result, (ANY_MODULE, constant.text))
            elif node is not given[0] and site.how is Use.CALLED:
                looked_in = self._chain_of(site.code, given[0])
                self.names.use((*looked_in, constant.text), site.row, site.how)

    def _run(self, site: _Site, function: str, arguments: _Arguments) -> None:
        if function in _TAKE_NAMESPACE and (arguments.positional[1:] or arguments.named):
            self.strings.leave_all_open(in_text=True)
        if function == "builtins.compile" and not _is_compile(arguments):
            return
        is_open = arguments.has_more
        path = None
        for parameter in CODE_RUNNERS[function]:
            node = arguments.get(parameter)
            if node is None or node.type == "lambda":  # timeit also takes a function
                continue
            folded = self.strings.fold(site.code, node)
            if not (folded.values or is_open) and function in _RUN_A_FILE:
                path = self.paths.read_by(site.code, node)
            is_open |= not folded.is_complete and path is None
            for constant in folded.values:
                if not isinstance(constant.value, str | bytes):
                    is_open = True
                elif self._is_new(site, function, constant):
                    self._run_constant(site.row, function, constant)
        if path is not None and not is_open:
            self.file_runs[site.node.id, function] = (function, path, site.row)
        else:
            self.file_runs.pop((site.node.id, function), None)
        self._leave(site, function, is_open, lambda: self.names.report(function, site.row))

    def _run_constant(self, row: int, function: str, constant: Constant) -> None:
        if constant not in self._inner_code:
            self._inner_code[constant] = _as_code(constant)
        code = self._inner_code[constant]
        if constant.was_encoded:
            self._report(KIND_PY_PAYLOAD, row, "decoded and run", Capability.ENCODED_PAYLOAD)
        if constant.was_encoded or not code.is_read:
            self.names.report(function, row)
        elif code.hidden:
            self._hidden(row, code.hidden)
        self._run_text(code.text, row, function)

    def _run_text(self, text: str, row: int, function: str) -> None:
        if not self._read(text, row):
            self.names.report(function, row)

    def _read(self, text: str, row: int) -> bool | None:
        """Read a text as part of the file, once, wherever it is used."""
        if text not in self._inner_texts:
            self._first_rows[text] = row
            self._inner_texts[text] = self._read_inner(text.lstrip(" \t"), row)
        elif row != self._first_rows[text]:
            self._repeat(self._first_rows[text], row)
        return self._inner_texts[text]

    def _import(self, site: _Site, function: str, arguments: _Arguments) -> None:
        nodes = [arguments.get(parameter) for parameter in IMPORTERS[function]]
        node = next((n for n in nodes if n is not None), None)
        names, is_open = self._names_in(site, node)
        packages, is_open_package = self._packages(site, arguments)
        for constant in names:
            is_open |= constant.text.startswith(".") and is_open_package
            for package in packages:
                if self._is_new(site, function, (constant, package)):
                    self._load(site, _absolute(constant.text, package))
        if not is_open:
            self._leave(site, function, False, None)
            return
        if self._is_new(site, function):
            self.names.chosen_at_run_time(site.result)
        # Something below a package that is named here cannot be os or subprocess.
        start = self.strings.start_of(site.code, node)
        is_harmless = "." in start and not (start.startswith(".") and is_open_package)
        for package in packages:
            is_harmless &= _absolute(start, package).partition(".")[0] not in KNOWN
        self._leave(site, function, not is_harmless, lambda: self.names.report(function, site.row))

    def _packages(self, site: _Site, arguments: _Arguments) -> tuple[list[str], bool]:
        """The packages in which a name such as ".request" can be, "" for that of the file, and
        whether it can be in any other."""
        node = arguments.get(1) or arguments.get("package")
        if node is None:
            return [""], False
        names, is_open = self._names_in(site, node)
        return [constant.text.strip(".") for constant in names] or [""], is_open

    def _load(self, site: _Site, written: str) -> None:
        # An entry point is written "name = module:function".
        written = written.rpartition("=")[2].strip()
        level = len(written) - len(written.lstrip("."))
        parts = tuple(plain_name(p) for p in written.replace(":", ".").split(".") if p)
        if level or not parts:
            level = max(level, 1)
            parts = (RELATIVE, *parts)
        for module in (parts, parts[:1]):  # __import__("a.b") gives "a"
            self.names.imports(module, site.row, site.result, level)
        self.names.use((site.result,), site.row, site.how)

    def _get(self, site: _Site, function: str, arguments: _Arguments) -> None:
        position, key = GETTERS[function]
        looked_in: Chain = ("",)
        if position is not None:
            base = arguments.get(position)
            looked_in = ("",) if base is None else self._chain_of(site.code, base)
        keys = arguments.positional[key:] if position is None else [arguments.get(key)]
        for node in keys or [None]:
            self._look_up(site, looked_in, node, function)

    def _look_up(self, site: _Site, looked_in: Chain, key: Node | None, function: str) -> None:
        """An attribute whose name is a string."""
        names, is_open = self._names_in(site, key)
        for constant in names:
            parts = tuple(plain_name(p) for p in constant.text.split("."))
            self._use_name(("", *parts), site.row)
            if self.names.can_matter(parts) and self._is_new(site, function, constant):
                self.names.bind(site.result, (*looked_in, *parts))
                self.names.use((*looked_in, *parts), site.row, site.how)
        self._leave(
            site,
            function,
            is_open and not self._is_harmless(site, key),
            lambda: self.names.unresolved(looked_in, site.row, function),
        )
        # "attrgetter" only gets the object later.
        if looked_in[0] or GETTERS.get(function, (0, 0))[0] is None:
            self._leave_to_package(site, looked_in, is_open)

    def _leave_to_package(self, site: _Site, looked_in: Chain, is_open: bool) -> None:
        self._leave(
            site, "own names", is_open, lambda: self.names.leads_anywhere(looked_in, site.row)
        )

    def _is_harmless(self, site: _Site, key: Node | None) -> bool:
        """Whether no known name starts the way this one does: ``getattr(os, "O_" + flag)``."""
        start = self.strings.start_of(site.code, key)
        if "." in start:
            return False  # "attrgetter" goes from one attribute to the next
        at = bisect_left(_SORTED_PARTS, start)
        return at == len(_SORTED_PARTS) or not _SORTED_PARTS[at].startswith(start)

    def _look_up_key(self, site: _Site, looked_in: Chain, key: Node | None) -> None:
        """A string in brackets or given to ``get``: a key of any data, unless the dictionary is
        one of names."""
        names, is_open = self._names_in(site, key)
        is_namespace = self.names.is_namespace(looked_in)
        is_known = bool(self.names.stands_for(looked_in))
        how = Use.KEY if site.how is Use.NAMED else site.how
        for constant in names:
            name = plain_name(constant.text)
            if is_namespace or looked_in[-1] in self._dictionaries:
                self._use_name((name,) if is_namespace else ("", name), site.row)
            if not is_namespace and not self.names.can_matter((name,)):
                continue
            if not self._is_new(site, "[]", (constant, is_namespace, is_known)):
                continue
            if is_namespace:
                if name == ".":
                    self.uses_own_module = True
                    continue
                self._load(site, name)
                self.names.bind(site.result, (name,))
            else:
                # "fork" can be the key of any data. Used right here, it is judged by how.
                if is_known:
                    self.names.bind(site.result, (*looked_in, name))
                self.names.use((*looked_in, name), site.row, how)
        if is_namespace and is_open and self._is_new(site, "[]"):
            self.names.chosen_at_run_time(site.result)
        self._leave(
            site,
            "[]",
            is_open,
            lambda: self.names.unresolved(looked_in, site.row, "builtins.getattr", is_key=True),
        )
        # Any other dictionary only holds data, and "sys.modules" has no functions.
        if is_namespace and looked_in[-1] != "modules":
            self._leave_to_package(site, looked_in, is_open)

    # Environment variables

    def _find_gathered(self, deadline: Deadline) -> None:
        """Calls that are given all environment variables, or go through all of them."""
        self._find_holders(deadline)
        for chain, sites in in_time(self._calls.items(), deadline):
            name = chain[-1]
            if name in _GOES_THROUGH and chain[1:]:
                for site in in_time(sites, deadline):
                    if self._is_any_environment(self._meanings(site.code, site.node, chain[:-1])):
                        self._report_gathered(site, name)
            elif name in _GATHERS:
                for site in in_time(sites, deadline):
                    given = site.node.child_by_field_name("arguments")
                    if self._is_any_environment(self._parts_of(site.code, given)):
                        self._report_gathered(site, name)
        for code, node in in_time(self._built, deadline):
            parts = [c for c in node.named_children if c.type == "interpolation"]  # f"{os.environ}"
            parts += self._formatted(code, node)
            if any(self._is_any_environment(self._parts_of(code, part)) for part in parts):
                self._report(KIND_ALL_VARIABLES, code.row_of(node), "str", Capability.ALL_VARIABLES)
        rows = [
            code.row_of(node)
            for code, node in in_time(self._gone_through, deadline)
            if self._is_environment(self._chain_of(code, _without_keys(code, node)))
        ]
        # A loop over the names has to read each of the variables as well. In a function that is
        # given them, it mostly makes a copy.
        for row in rows if rows and self._looks_up_variables() else ():
            self._report(KIND_ALL_VARIABLES, row, "for", Capability.ALL_VARIABLES)

    def _formatted(self, code: PythonCode, node: Node) -> list[Node]:
        """What is put into a text as a whole, and not only what the text names of it, as in
        ``"%(HOME)s" % os.environ`` and ``"{HOME}".format(**os.environ)``."""
        if (
            node.type == "binary_operator"
            and code.text(node.child_by_field_name("operator")) == "%"
        ):
            text = self.strings.fold(code, node.child_by_field_name("left")).only
            if text is None or not _NAMED_PART_RE.search(str(text.value)):
                return [node.child_by_field_name("right")]
        elif node.type == "call" and code.text(node.child_by_field_name("function")).endswith(
            ".format"
        ):
            given = node.child_by_field_name("arguments").named_children
            return [part for part in given if part.type != "dictionary_splat"]
        return []

    def _find_holders(self, deadline: Deadline) -> None:
        """Lets each name that is given all variables, or something with them, stand for them."""
        self._parameters.sort(deadline)
        for name, code, node in in_time(self._collected, deadline):
            self._hold(name, self._parts_of(code, node))
        for chain, sites in in_time(self._calls.items(), deadline):
            of, function = chain[:-1], chain[-1]
            for site in in_time(sites, deadline):
                if function == "copy" and of:
                    self._hold(site.result, self._meanings(site.code, site.node, of))
                elif function == "update" and of:  # data.update(os.environ)
                    given = site.node.child_by_field_name("arguments")
                    self._hold(of[-1], self._parts_of(site.code, given))
                if function in _COPIES:  # dict(environment)
                    given = site.node.child_by_field_name("arguments")
                    self._hold(site.result, self._parts_of(site.code, given))
                if function in self._functions:
                    self._hold(site.result, [(_result(function),)])
                    given = _Arguments.of(site)
                    for which, node in (*enumerate(given.positional), *given.named.items()):
                        name = _argument(function, which)
                        self._hold(name, self._parts_of(site.code, node))
                if function in self._takes_more:
                    given = site.node.child_by_field_name("arguments")
                    self._hold(_argument(function, "any"), self._parts_of(site.code, given))
        self.names.spread(deadline)

    def _hold(self, name: str, chains: Iterable[Chain]) -> None:
        for chain in chains:
            self.names.hold(name, chain)

    def _parts_of(self, code: PythonCode, node: Node | None) -> Iterator[Chain]:
        """What a value is made of, parameters also under a name of their own."""
        for chain in self._chains_in(code, node):
            yield from self._meanings(code, node, chain)

    def _meanings(self, code: PythonCode, node: Node, chain: Chain) -> Iterator[Chain]:
        yield chain
        if parameter := self._parameters.find(code, chain[0], node.start_byte):
            yield (parameter, *chain[1:])

    def _looks_up_variables(self) -> bool:
        """Whether the file reads a variable by a name that changes."""
        for site in self._keys:
            key = site.node.child_by_field_name("subscript")
            base = site.node.child_by_field_name("value")
            if key.type != "string" and self._is_environment(self._chain_of(site.code, base)):
                return True
        for chain, sites in self._calls.items():
            is_read = chain[-1] in ("get", "pop") and self._is_environment(chain[:-1])
            if is_read or not _READS_VARIABLE.isdisjoint(self.names.stands_for(chain)):
                first = (_Arguments.of(site).get(0) for site in sites)
                if any(node is not None and node.type != "string" for node in first):
                    return True
        return False

    def _is_environment(self, chain: Chain) -> bool:
        # Nothing is left of the chain of ``items()`` without its last part.
        return bool(chain) and self.names.is_environment(chain)

    def _is_any_environment(self, chains: Iterable[Chain]) -> bool:
        return any(map(self._is_environment, chains))

    def _find_names_asked_for(self, deadline: Deadline) -> None:
        """Calls that look up a name of a computer that the file puts together. The name reaches a
        server of whoever owns the domain, with anything that it is made from."""
        made: set[str] = set()
        for name, _, node in self.strings.bound():
            if _is_put_together(node):
                made.add(name)
        for chain, sites in in_time(self._calls.items(), deadline):
            if chain[-1] not in _ASKS_FOR_NAME or _ASKS.isdisjoint(self.names.stands_for(chain)):
                continue
            for site in sites:
                node = _Arguments.of(site).get(0)
                if node is not None and (_is_put_together(node) or site.code.text(node) in made):
                    self._report(KIND_PY_NAME, site.row, "socket", Capability.NETWORK)

    def _report_gathered(self, site: _Site, name: str) -> None:
        self._report(KIND_ALL_VARIABLES, site.row, name, Capability.ALL_VARIABLES)

    # Code from the network

    def _find_fetched_code(self, deadline: Deadline) -> None:
        """Calls that run what came over the network, on whichever line it was fetched.

        Names are not told apart by function, so a path can seem to be made from anything that a
        file downloads. A program therefore only counts if what it is given was at most decoded.
        """
        programs: list[tuple[_Site, str, list[Node]]] = []
        runners: list[tuple[_Site, str, list[Node]]] = []
        for chain, sites in in_time(self._calls.items(), deadline):
            functions = sorted(self.names.stands_for(chain) & CODE_RUNNERS.keys())
            started = [] if functions else sorted(filter(_is_program, self.names.called(chain)))
            for site in in_time(sites, deadline) if functions or started else ():
                given = _Arguments.of(site)
                if started:
                    programs.append((site, started[0], _commands_in(site.code, given)))
                elif functions != ["builtins.compile"] or _is_compile(given):
                    nodes = [given.get(p) for name in functions for p in CODE_RUNNERS[name]]
                    runners.append((site, functions[0], [node for node in nodes if node]))
        self._check_commands([site for site, _, _ in programs], deadline)
        self._report_hidden([*programs, *runners], deadline)
        if not (programs or runners) or not self.names.uses_network(deadline):
            return
        self._pass_on_origin([*self._made, *self.strings.bound()], deadline)
        self._pass_on_origin(self._arguments(_DECODES.__contains__), deadline)
        self._report_fetched(programs, deadline)
        if runners:
            self._pass_on_origin(self._arguments(lambda name: name not in _DECODES), deadline)
            self._report_fetched(runners, deadline)

    def _report_hidden(self, runs: list[tuple[_Site, str, list[Node]]], deadline: Deadline) -> None:
        """Calls that run something that the file puts together from characters."""
        given = [(site.code, site.node, node) for site, _, nodes in runs for node in nodes]
        found, certain = self.decoded.find(given, deadline)
        unknown = {
            call.id for code, call, node in given if self.strings.fold(code, node).only is None
        }
        if unknown - found and hides_shifted_code(self._text, deadline):
            found |= unknown
            certain |= unknown
        for site, function, _ in runs:
            if site.node.id in found:
                detail = "decoded and run" if site.node.id in certain else CHANGED_AND_RUN
                self._report(KIND_PY_PAYLOAD, site.row, detail, Capability.ENCODED_PAYLOAD)
                self._report(KIND_PY_DYNAMIC_CODE, site.row, function, Capability.DYNAMIC_CODE)

    def _check_commands(self, sites: list[_Site], deadline: Deadline) -> None:
        """Commands that get something from elsewhere or start a build tool or a script."""
        if not sites:
            return
        self._program_calls = {site.node.id for site in sites}
        for name, code, node in self.strings.bound():
            self._parts.setdefault(name, []).append((code, node))
        for name, code, node in self._made:
            for key in (name, f".{name}"):
                self._parts.setdefault(key, []).append((code, node))
        for chain, calls in self._calls.items():
            if len(chain) > 1 and chain[-1] in _ADDING_METHODS:
                name = chain[0] if len(chain) == 2 else f".{chain[-2]}"
                self._parts.setdefault(name, []).extend(
                    (call.code, node) for call in calls for node in _Arguments.of(call).positional
                )
        for site in in_time(sites, deadline):
            self._last_row = site.row
            given = _Arguments.of(site)
            nodes = [*given.positional, *(given.named.get(name) for name in _COMMAND_NAMES)]
            command = self._read_words([(site.code, node) for node in nodes if node])
            if command.gets_something:
                self._report(KIND_PY_FETCH_COMMAND, site.row, "", Capability.NETWORK)
            if command.publishes:
                self._report(KIND_PY_PUBLISH_COMMAND, site.row, "", Capability.PUBLISH)
            if command.lists_variables:
                self._report(KIND_ALL_VARIABLES, site.row, "env", Capability.ALL_VARIABLES)
            for tool in command.tools:
                self.build_tools.setdefault(tool, set()).add(site.row)

    def _read_words(
        self, parts: list[_Part], is_first: bool = True, is_given: bool = False, depth: int = 0
    ) -> _Command:
        """Read a command, whether it is text or a list of words.

        An expression of which only a part is known is followed by what it is made of, so that no
        text in it is missed. ``is_first`` says that no word is in front of these.
        """
        found: list[_Command] = []
        words: list[str] = []
        # With whether a part can hold words of the command, or is only used to work them out.
        pending = [(code, node, True) for code, node in reversed(parts)]
        while pending:
            code, node, holds = pending.pop()
            if node.type in _HOLD_WORDS:
                pending += ((code, part, holds) for part in reversed(operands_of(node)))
                continue
            if node.id in self._program_calls:  # looked at on its own
                words.append(_GAP)
                continue
            known = self.strings.fold(code, node)
            texts = [
                item.text
                for constant in known.values
                for item in (constant.value if isinstance(constant.value, tuple) else (constant,))
            ]
            name = _name_in(code, node) if holds and not known.is_complete else ""
            is_start = is_first and not words
            if not known.is_complete:
                pending += ((code, *part) for part in reversed(_made_of(code, node, holds)))
            texts = texts or [self._text_of(code, node)]
            for text in texts:
                if is_given and text not in ("", _GAP):
                    self._add_given(text)
                    if not text.startswith("-"):
                        is_given = text in _WORDS_OF_OPTIONS or not holds
                if text not in self._texts_read and any(map(str.isspace, text)):
                    self._add_scripts(text, True)  # a single word can be anything
                found.append(self._read_text(text))
                is_given |= found[-1].is_given
            words += texts
            if name and depth < _MAX_DEPTH_OF_NAMES:  # what was added to it later comes last
                found.append(self._read_name(name, is_start, is_given, depth + 1))
                is_given = found[-1].is_given
        together = " ".join(words)
        if (is_first or len(words) > 1) and self._has_room(together):
            self._add_scripts(together, is_first)
            found.append(self._read_text(together))
        return _Command(
            any(command.gets_something for command in found),
            any(command.publishes for command in found),
            frozenset().union(*(command.tools for command in found)),
            is_given,
            is_first and lists_variables(together),
        )

    def _read_name(self, name: str, is_first: bool, is_given: bool, depth: int) -> _Command:
        """Everything that a name is given, or that is added to a list with this name."""
        key = (name, is_first, is_given, depth)
        if key not in self._names_read:
            parts = self._parts.get(name)
            self._names_read[key] = (
                self._read_words(parts, is_first, is_given, depth)
                if parts
                else _Command(is_given=is_given)
            )
        return self._names_read[key]

    def _read_text(self, text: str) -> _Command:
        if text not in self._texts_read:
            tools = set()
            for word in set(_WORD_RE.findall(text)):
                if tool := tool_called(word):
                    tools.add(tool)
                else:
                    self.paths.word(word)
            how = sends(text)
            gets_something = (
                Capability.NETWORK in how or has_fetch_command(text) or installs_packages(text)
            )
            is_open = is_interpreter(text) or (" " in text.strip() and awaits_script(text))
            self._texts_read[text] = _Command(
                gets_something, Capability.PUBLISH in how, frozenset(tools), is_open
            )
        return self._texts_read[text]

    def _add_scripts(self, command: str, has_start: bool) -> None:
        self.shell_scripts.update(filter(None, map(self.paths.word, given_to_shell(command))))
        if has_start:
            self.started_files.update(map(self.paths.word, started_by_path(command)))

    def _add_given(self, text: str) -> None:
        """What follows a shell in a list: one word, or a text that is split into some later."""
        if text not in self._texts_given:
            self._texts_given.add(text)
            self._add_scripts(f"sh {text}", False)
            if not text.startswith("-"):
                self.shell_scripts.add(self.paths.word(script_path(text)))

    def _text_of(self, code: PythonCode, node: Node | None, depth: int = 0) -> str:
        """A text with a gap for each part of it that is not known."""
        if node is None or depth > _MAX_DEPTH_OF_TEXT:
            return _GAP

        def texts(nodes: Iterable[Node]) -> list[str]:
            return [self._text_of(code, inner, depth + 1) for inner in nodes]

        constant = self.strings.fold(code, node).only
        if constant is not None:
            return constant.text if self._has_room(constant.text) else _GAP
        if is_sum(code, node):
            return "".join(texts(sum_operands(code, node)))
        if node.type == "string_content":
            return decode_escapes(code.text(node))
        if node.type == "interpolation":
            return self._text_of(code, node.child_by_field_name("expression"), depth + 1)
        if node.type in ("string", "concatenated_string"):
            inner = ("string", "string_content", "interpolation")
            return "".join(texts(c for c in node.named_children if c.type in inner))
        template, given = _filled_in(code, node)
        if template is not None:
            values = iter(texts(given))
            text = self._text_of(code, template, depth + 1)
            return _GAP_RE.sub(lambda _: next(values, _GAP), text)
        path = self.paths.end_of(code, node)
        return f"{_GAP}/{path}" if path else _GAP

    def _has_room(self, text: str) -> bool:
        """The same text can be part of any number of commands."""
        if 0 <= self._command_chars < len(text):
            self._hidden(self._last_row, "nested commands")
        self._command_chars -= len(text)
        return self._command_chars >= 0

    def _arguments(self, is_wanted: Callable[[str], bool]) -> Iterator[_Made]:
        """The result of each call of the functions with what it is given."""
        for chain, sites in self._calls.items():
            for site in sites if is_wanted(chain[-1]) else ():
                for node in _Arguments.of(site).positional:
                    yield name_of(site.node), site.code, node

    def _pass_on_origin(self, made: Iterable[_Made], deadline: Deadline) -> None:
        for name, code, value in in_time(made, deadline):
            for chain in self._chains_in(code, value):
                self.names.bind(name, (*chain, MADE_FROM))
        self.names.spread(deadline)

    def _report_fetched(
        self, runs: list[tuple[_Site, str, list[Node]]], deadline: Deadline
    ) -> None:
        for site, function, nodes in in_time(runs, deadline):
            chains = (chain for node in nodes for chain in self._chains_in(site.code, node))
            if any(map(self.names.is_fetched, chains)):
                self._report(KIND_PY_REMOTE_CODE, site.row, function, Capability.REMOTE_CODE)

    def _chains_in(self, code: PythonCode, node: Node | None) -> list[Chain]:
        """The names and calls that a value is made of."""
        chains = []
        pending = [node] if node is not None else []
        while pending:
            node = pending.pop()
            if node.type in ("identifier", "attribute", "call", "subscript"):
                chains.append(self._chain_of(code, node))
            else:
                pending += node.named_children
        return chains

    # Strings that hide something

    def _check_built(self, deadline: Deadline) -> None:
        for code, node in in_time(self._built, deadline):
            if is_sum(code, node):
                constants = self.strings.runs(code, node)
            else:
                constants = list(self.strings.fold(code, node).values)
            for constant in constants:
                if not isinstance(constant.value, str | bytes):
                    continue
                signs = self._checked.get(constant)
                if signs is None:
                    self.paths.text(constant.text)
                    signs = list(self._signs_of(constant))
                    self._checked[constant] = list({s[0]: s for s in signs}.values())
                # Wherever it is used: the first place can be a function that nobody calls.
                for kind, detail, capability in signs:
                    self._report(kind, code.row_of(node), detail, capability)

    def _signs_of(self, constant: Constant) -> Iterator[Sign]:
        yield from signs_in_text(constant.text)
        text = constant.text.strip()
        if len(text) <= _MAX_NAME_CHARS:
            words = text.lower().replace(":", ".").split(".")
            # "abc" is the name of a module, but on its own it is what tests encode and decode.
            is_name = words != ["abc"] and TELLING_WORDS.issuperset(words)
            if is_name and constant.hidden_words():
                yield KIND_PY_HIDDEN_NAME, text[:_DETAIL_CHARS], Capability.MANGLED_NAMES
        if (
            isinstance(constant.value, bytes)
            and (found := self._packed(constant.value))
            or (found := encoded_payload(constant.text))
        ):
            yield KIND_PY_PAYLOAD, found, Capability.ENCODED_PAYLOAD

    def _packed(self, data: bytes) -> str:
        if data in self._pickles:
            return self._pickles[data]
        # Nobody puts a harmless pickle together from parts.
        return read_pickle(data, lambda name: False).kind or binary_payload(data)

    def _hidden(self, row: int, name: str) -> None:
        self._report(KIND_PY_HIDDEN_NAME, row, name[:_DETAIL_CHARS], Capability.MANGLED_NAMES)


def _is_compile(given: _Arguments) -> bool:
    """Files also import ``re.compile`` under this name, which takes less."""
    return len(given.positional) > 2 or "mode" in given.named


def _is_program(function: str) -> bool:
    return (
        CAPABILITIES[function] is Capability.PROCESS
        and function.partition(".")[0] in _START_PROGRAMS
    )


def _filled_in(code: PythonCode, node: Node) -> tuple[Node | None, list[Node]]:
    """The template of ``template % values`` or ``template.format(values)``, and the values."""
    if node.type == "binary_operator" and code.text(node.child_by_field_name("operator")) == "%":
        right = node.child_by_field_name("right")
        return node.child_by_field_name("left"), (
            operands_of(right) if right.type == "tuple" else [right]
        )
    function = node.child_by_field_name("function") if node.type == "call" else None
    if function is None or function.type != "attribute":
        return None, []
    if code.name(function.child_by_field_name("attribute")) != "format":
        return None, []
    arguments = operands_of(node.child_by_field_name("arguments"))
    return function.child_by_field_name("object"), [
        a.child_by_field_name("value") if a.type == "keyword_argument" else a for a in arguments
    ]


def _made_of(code: PythonCode, node: Node, holds: bool) -> list[tuple[Node, bool]]:
    """What an expression is made of, with whether that can hold words of a command as well.

    A sum, a template and a choice give what is in them. What another function makes of the things
    it is given is not known, and neither is what they are.
    """
    if is_sum(code, node):
        return [(part, holds) for part in sum_operands(code, node)]
    if node.type == "attribute":
        return [(node.child_by_field_name("object"), False)]
    if node.type == "keyword_argument":
        return [(node.child_by_field_name("value"), holds)]
    if node.type == "call":
        function = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        return [(function, holds), (arguments, False)]
    holds &= node.type in _GIVE_THEIR_PARTS
    return [(part, holds) for part in operands_of(node)]


def _name_in(code: PythonCode, node: Node) -> str:
    """The name of a variable, or of an attribute with a dot in front."""
    if node.type == "identifier":
        return code.name(node)
    is_attribute = node.type == "attribute"
    return f".{code.name(node.child_by_field_name('attribute'))}" if is_attribute else ""


def _commands_in(code: PythonCode, given: _Arguments) -> list[Node]:
    """What a call that starts a program runs: the program itself, code for it, or its input."""
    found = [given.named[name] for name in ("args", "input", "cmd") if name in given.named]
    found += given.positional[:1]
    commands = []
    for node in found:
        if node.type not in ("list", "tuple"):
            commands.append(node)
            continue
        items = operands_of(node)
        commands += items[:1]
        commands += (
            item
            for before, item in pairwise(items)
            if before.type == "string" and _TAKES_CODE_RE.fullmatch(code.text(before)[1:-1])
        )
    return commands


def places_in_text(text: str) -> Iterator[Sign]:
    for kind, what in known_places(text):
        yield kind, what, PLACE_CAPABILITIES[kind]


def signs_in_text(text: str) -> Iterator[Sign]:
    """What a text shows whatever it is used for."""
    yield from places_in_text(text)
    if text in SECRET_VARIABLES:
        yield KIND_SECRET_VARIABLE, text, Capability.SECRET_VARIABLE
    for address in public_ipv4_literals(text):
        yield KIND_PY_IP, address, Capability.IP_LITERAL
    for path in sensitive_paths(text):
        yield KIND_PY_SENSITIVE_PATH, path, Capability.SENSITIVE_PATH
    if name := startup_name(text):
        yield KIND_PY_STARTUP_NAME, name, Capability.STARTUP_FILE
    for kind, detail in attack_signs(text):
        yield kind, detail, SIGN_CAPABILITIES[kind]
    if download_commands(text):
        yield KIND_PY_REMOTE_COMMAND, "", Capability.REMOTE_COMMAND
    if has_fetch_command(text) or has_send_command(text):
        yield KIND_PY_FETCH_COMMAND, "", Capability.NETWORK


def _is_put_together(node: Node) -> bool:
    if node.type == "call":
        function = node.child_by_field_name("function")
        name = function.child_by_field_name("attribute") if function is not None else None
        return name is not None and name.text in (b"format", b"join")
    return node.type in ("binary_operator", "concatenated_string") or (
        node.type == "string" and any(part.type == "interpolation" for part in node.named_children)
    )


def _without_keys(code: PythonCode, node: Node) -> Node:
    """``d`` in ``d.keys()``, ``sorted(d)`` and the like."""
    while node.type == "call" and (function := node.child_by_field_name("function")) is not None:
        if function.type == "attribute":
            inner = function.child_by_field_name("object")
            is_known = code.name(function.child_by_field_name("attribute")) == "keys"
        else:
            inner = next(iter(operands_of(node.child_by_field_name("arguments"))), None)
            is_known = code.text(function) in ("sorted", "list", "tuple", "set")
        if inner is None or not is_known:
            break
        node = inner
    return node


def _absolute(name: str, package: str) -> str:
    """``.a`` in the package ``b.c`` is ``b.c.a``, and ``..a`` is ``b.a``."""
    if not package or not name.startswith("."):
        return name
    plain = name.lstrip(".")
    parts = package.split(".")
    return ".".join([*parts[: len(parts) - (len(name) - len(plain) - 1)], plain])


def _as_code(constant: Constant) -> _InnerCode:
    hidden = ", ".join(constant.hidden_words())
    if isinstance(constant.value, bytes):
        source = read_source(constant.value)
        return _InnerCode(source.text, not source.unread_encoding, hidden)
    return _InnerCode(as_python_reads(constant.text), True, hidden)
