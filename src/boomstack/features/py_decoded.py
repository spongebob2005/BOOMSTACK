"""Find out whether what a Python file runs is something that only the program itself can read.

``exec(bytes(n ^ 7 for n in DATA))`` runs code that nobody sees in the source. There is no end of
ways to store such a text, so what counts is that a value written in the package becomes the code
by a step that makes other characters of it: decoding, arithmetic with the numbers of characters, a
table of letters, reading backwards. A template engine or a console also runs what it has put
together, but from what it is given by others.

Values are followed back from the place that runs them: through variables, attributes, containers,
and the parameters and results of the functions of the file. Variables are told apart by function
here, unlike in ``py_flow``: half the functions of a file can have one called "text".
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from encodings.aliases import aliases
from enum import IntEnum
from typing import Literal

from tree_sitter import Node

from ..deadline import Deadline
from .encoded import encoded_payload, hides_text_in_escapes
from .py_names import STRING_MAKERS
from .py_strings import (
    Constant,
    PythonCode,
    StringFolder,
    is_sum,
    operands_of,
    sum_operands,
)
from .syntax_tree import STEPS_PER_CHECK


class _How(IntEnum):
    """What is done with a value on its way to the place that runs it. That decides what a constant
    has to be to count as hidden code."""

    RUN = 0  # it is run as it is: a text that nobody can read
    PART = 1  # the same, and other parts come right before and after it
    PARTS = 2  # the same for a list of such parts
    APART = 3  # its characters are taken one by one, or backwards: any text
    TEXTS = 4  # the same is done with each text of a list
    PICKED = 5  # its items are put together in another order: any text, or a list of pieces
    KEY = 6  # it is looked up in a table that may hold letters: a text that nobody can read
    LETTERS = 7  # the same for each of its characters or items: a text, or a list of letters
    ELSEWHERE = 8  # a function of another file gets it: numbers, or a text that nobody can read
    NUMBERS = 9  # bytes are made of it: numbers
    CODES = 10  # the same for characters. Nobody needs the length of something as one
    DECODED = 11  # another text is made of it: anything


# The same for a list of which each item is used in turn.
_ITEMS_OF = {
    _How.PART: _How.APART,
    _How.APART: _How.TEXTS,
    _How.KEY: _How.LETTERS,
    _How.NUMBERS: _How.CODES,
}

# The same for one item of a list. What is said about the order was about the list.
_ONE_ITEM = {
    _How.PART: _How.RUN,
    _How.PARTS: _How.PART,
    _How.APART: _How.RUN,
    _How.TEXTS: _How.APART,
}

# Functions that make other characters of a text, and those that make them of numbers.
_DECODERS = STRING_MAKERS - {
    *("builtins.str", "builtins.map", "builtins.list", "builtins.tuple", "builtins.compile"),
    *("builtins.bytes", "builtins.bytearray", "builtins.chr", "builtins.unichr"),
    *("builtins.reversed", "codecs.decode"),
    *("textwrap.dedent", "ast.parse", "codeop.compile_command"),
}
_FROM_NUMBERS = frozenset(
    {"builtins.bytes", "builtins.bytearray", "builtins.chr", "builtins.unichr"}
)
# The same by name, for objects and for modules that are not known.
_DECODING_NAME_RE = re.compile(
    r"(?:translate|fromhex|xor|decode|decrypt|decompress|unhex|inflate|unquote|unescape|a2b)(?!d)",
    re.I,
)
_GIVE_BYTES = frozenset({"to_bytes", "tobytes", "pack", "pack_into"})
_CODEC_FUNCTIONS = frozenset({"decode", "encode", "str", "bytes", "bytearray"})
# Text is only added, repeated or filled in.
_ARITHMETIC = frozenset({"^", "-", "<<", ">>", "&", "//", "^=", "-=", "<<=", ">>=", "&="})
# Answers to a question, and what comes from elsewhere.
_GIVE_SOMETHING_ELSE = frozenset(
    {
        *("open", "isinstance", "issubclass", "hasattr", "input", "raw_input", "urlopen"),
        *("listdir", "read_text", "read_bytes", "request", "post", "recv", "recvfrom"),
    }
)
# In the module "re", what they are given first is the pattern.
_WITH_PATTERN = frozenset(
    {"match", "search", "fullmatch", "finditer", "findall", "split", "sub", "subn"}
)
# What a command prints can be a text that it is given.
_RUN_A_COMMAND = frozenset({"check_output", "getoutput", "run", "Popen", "popen"})
# Of these, only the object they belong to is part of the result.
_TRIM = frozenset(
    {
        *("strip", "lstrip", "rstrip", "removeprefix", "removesuffix", "split", "rsplit"),
        *("partition", "rpartition", "splitlines", "lower", "upper", "swapcase", "title"),
        *("read", "readline", "group"),
    }
)
_GIVE_A_NUMBER = frozenset({"int", "float", "ord"})
_GIVE_A_POSITION = frozenset({"index", "rindex", "find", "rfind"})
_LOOK_UP = frozenset({"get", "pop", "setdefault", "getattr", "getitem"})
_MEASURE = frozenset({"len", "bool", "id", "hash", "count"})
_GIVE_THE_ITEMS = frozenset(
    {
        *("list", "tuple", "iter", "zip", "enumerate", "map", "chain", "islice", "zip_longest"),
        *("set", "deque"),
    }
)
_GIVE_THE_TEXT = _GIVE_THE_ITEMS | {
    *("str", "encode", "decode", "replace", "strip", "lstrip", "rstrip", "lower", "upper", "sub"),
    *("swapcase", "title", "dedent", "loads", "literal_eval", "reversed", "sorted", "filter"),
    *("next", "cycle", "from_iterable", "StringIO", "BytesIO", "read", "getvalue"),
}
_WORDS = frozenset({"string", "concatenated_string"})
_CHANGE_THE_ITEMS = frozenset({"reversed", "sorted", "filter"})
_CUT = frozenset({"split", "rsplit", "splitlines", "partition", "rpartition"})
_CALL_FOR_EACH = frozenset({"map", "filter", "reduce", "accumulate", "imap"})
_REPLACE = frozenset({"sub", "subn"})  # with what a function makes of each match
_CALL_ONCE = frozenset({"partial", "submit", "Thread", "Process", "Timer", "apply", "apply_async"})

_LOOPS = frozenset(
    {"generator_expression", "list_comprehension", "set_comprehension", "dictionary_comprehension"}
)
_CONTAINERS = _LOOPS | {"list", "tuple", "set", "dictionary", "expression_list"}
_HOLD_PARTS = _CONTAINERS | {
    *("parenthesized_expression", "pair", "dictionary_splat", "boolean_operator"),
    *("await", "concatenated_string", "unary_operator", "yield"),
}
_HAVE_VALUE = frozenset({"keyword_argument", "named_expression", "assignment"})
# What a function or a class says about itself. A text can be stored there as well.
_ABOUT_ITSELF = frozenset(
    {"__doc__", "__annotations__", "__defaults__", "__kwdefaults__", "__code__", "__qualname__"}
)
_OWN_OBJECT = frozenset({"self", "cls"})
# Words that say how to decode something.
_SETTINGS = frozenset(
    {
        *(*aliases, *aliases.values(), "unicode_escape", "raw_unicode_escape", "utf_8_sig"),
        *("strict", "ignore", "replace", "backslashreplace", "xmlcharrefreplace"),
        *("surrogateescape", "surrogatepass", "big", "little"),
    }
)
_MAX_SETTING_CHARS = 20
# Encodings in which code looks the same, as far as it is English.
_PLAIN_ENCODING_RE = re.compile(
    r"utf_?8|u8|(?:us_)?ascii|latin|l1|iso_?8859|cp(?:12|4|8|9)|windows_|mbcs|ansi|oem|locale"
    r"|gb|big5|s(?:hift)?_?jis|euc|koi8|mac_"
)
_ENOUGH = 12  # characters: less is an option, a separator or a quote, such as chr(10)
_MIN_UNREADABLE_CHARS = 8
_MIN_NUMBERS = 8
_FIRST_PRINTABLE = 32  # the number of the space
_MIN_PIECE_CHARS = 12  # of a text of which the characters are taken one by one
_MAX_PIECE_CHARS = 6  # of a text in pieces. What longer ones say can be read
_MIN_WORDS = 5  # of a sentence, most of them without any signs in them
_MIN_PLAIN_SHARE = 0.6
_MAX_LETTER_CHARS = 3  # of what stands for a letter
_MAX_KEY_BITS = 64
_MAX_DOTS = 20  # in front of a name in a module
_NUMBERS_RE = re.compile(rf"[\s\[(]*+(?:\d{{1,3}}[\s,;:.|-]++){{{_MIN_NUMBERS - 1},}}+\d")
_PLACE_RE = re.compile(r"%[sdr]|\{\w*\}")
_SIGNS_RE = re.compile(r"[()'\"`;|&<>$/\\:=]")
_ACTING_SIGNS = frozenset("()'\"`;|&<>$/\\")
_FILLED_IN_RE = re.compile(r"\{{1,3}[\w:.]{0,8}\}{1,3}")
_PLAIN_WORDS_RE = re.compile(r"[-_./:;, ]*(?:[A-Za-z0-9]{1,11}(?:[-_./:;, ]+|$))*")
_MAX_TEMPLATE_CHARS = 60
_MAX_SIGNS = 2  # of a text that is not made of words
_CHARACTER_FORMAT_RE = re.compile(r"%[-+ #0-9.]*c|\{[^{}:]*:[^{}]*c\}")

_MODULE = 0  # the scope of what is outside of all functions and classes


@dataclass(slots=True)
class _Scope:
    """A function or a class."""

    name: str
    around: int
    is_class: bool
    parameters: Mapping[str, int | None] = field(default_factory=dict)  # None: takes any argument
    bases: Sequence[str] = ()
    given_back: list[_Value] = field(default_factory=list)


# What a name gets: all of the expression, each item of it in turn, or it grows by the expression or
# by one item that the expression gives.
_Use = Literal["value", "items", "joined", "item"]


_ADDS: Mapping[str, _Use] = {
    "write": "joined",
    **dict.fromkeys(("append", "appendleft", "insert", "add", "put"), "item"),
}


@dataclass(frozen=True, slots=True)
class _Value:
    """An expression, and the function it is in."""

    code: PythonCode
    node: Node
    scope: int
    use: _Use = "value"


@dataclass(slots=True)
class _Given:
    """What all calls of a function give to it."""

    at: dict[int, list[_Value]] = field(default_factory=dict)
    named: dict[str, list[_Value]] = field(default_factory=dict)
    unpacked: list[_Value] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class _Call:
    """A call in its parts."""

    value: _Value
    name: str
    function: Node | None  # unless it belongs to an object or a module
    owner: Node | None  # the object it belongs to, but not a module
    known: set[str]
    is_in_package: bool  # and in another file
    positional: list[Node]
    named: Mapping[str, Node]

    def arguments(self) -> list[Node]:
        return [*self.positional, *self.named.values()]


# What is followed: an expression by the number of its node, or something with a name. The number
# there tells apart things of the same name: the scope of a variable, the position of an argument.
_Key = int | tuple[str, int, str]
_State = tuple[_Key, _How]


class Decoded:
    """The values of one file, collected while its tree is walked."""

    def __init__(
        self,
        strings: StringFolder,
        functions: Callable[[PythonCode, Node], tuple[set[str], bool]],
    ) -> None:
        self._strings = strings
        self._functions_at = functions  # the known functions that a node can stand for
        self._scopes = [_Scope("", _MODULE, False)]
        self._around: list[tuple[int, int]] = []  # a node: where each scope ends, its number
        self._bound: dict[tuple[int, str], list[_Value]] = {}
        self._bound_anywhere: dict[str, list[_Value]] = {}
        self._added: dict[str, dict[int, list[_Value]]] = {}  # to what has the name, by scope
        self._byte_arrays: set[str] = set()
        self._shared: set[str] = set()  # names that a function sets for the code around it
        self._from_package: set[str] = set()  # names that come from its other files
        self._from_others: set[str] = set()
        self._first_names: dict[str, str] = {}  # what "import ... as" gives another name
        self._named: dict[str, list[int]] = {}  # functions and classes
        self._classes: set[str] = set()
        self._calls: dict[str, list[_Value]] = {}
        self._other_names: dict[str, set[str]] = {}  # of functions
        self._made_by: dict[str, set[str]] = {}  # the functions and classes a variable is from
        self._beside: dict[str, list[_Value]] = {}  # calls that call the function they are given
        self._given: dict[str, _Given] = {}
        self._scope_of: dict[int, int] = {}  # of calls
        self._values: dict[int, _Value] = {}
        self._amounts: dict[tuple[int, _How], tuple[Constant, int]] = {}  # by address

    # What the walk tells

    def start(self) -> None:
        """Another tree is walked from here."""
        self._around.clear()

    def enter(
        self,
        node: Node,
        name: str,
        parameters: Mapping[str, int | None],
        is_static: bool = False,
    ) -> None:
        """A function."""
        number, around = len(self._scopes), self._scope(node)
        if parameters and self._scopes[around].is_class and not is_static:
            # The object that a method belongs to is not among the arguments of a call.
            parameters = {n: at if at is None else at - 1 for n, at in parameters.items()}
        self._scopes.append(_Scope(name, around, False, parameters))
        self._around.append((node.end_byte, number))
        self._named.setdefault(name, []).append(number)

    def enter_class(self, node: Node, name: str, bases: Sequence[str]) -> None:
        number, around = len(self._scopes), self._scope(node)
        self._scopes.append(_Scope(name, around, True, bases=bases))
        self._around.append((node.end_byte, number))
        self._named.setdefault(name, []).append(number)
        self._classes.add(name)

    def enter_lambda(
        self, code: PythonCode, node: Node, parameters: Mapping[str, int | None]
    ) -> None:
        self.enter(node, _lambda_name(node), parameters)
        body = node.child_by_field_name("body")
        if body is not None:
            number = len(self._scopes) - 1
            self._scopes[number].given_back.append(_Value(code, body, number))

    def _scope(self, node: Node) -> int:
        while self._around and self._around[-1][0] <= node.start_byte:
            self._around.pop()
        return self._around[-1][1] if self._around else _MODULE

    def bind(self, name: str, code: PythonCode, node: Node, is_each: bool = False) -> None:
        """A variable, or an attribute with a dot in front, is given a value or each item of it."""
        scope = self._scope(node)
        use: _Use = "items" if is_each else "value"
        if not is_each and self._grows(code, node, name):
            use = "joined"  # text = more + text
        value = _Value(code, node, scope, use)
        self._bound.setdefault((scope, name), []).append(value)
        self._bound_anywhere.setdefault(name, []).append(value)
        if self._scopes[scope].is_class:
            self._bound_anywhere.setdefault(f".{name}", []).append(value)
        function = node
        if node.type == "call" and _called(code, node) in _CALL_ONCE:
            function = next(iter(_arguments(value)[0]), None)
        if other_name := _name_in(code, function):
            self._also_named(other_name.removeprefix("."), name)
        if node.type == "call":
            self._made_by.setdefault(name.removeprefix("."), set()).add(_called(code, node))
            self._also_named("__call__", name)  # it can be an object that is called
        if _is_byte_array(code, node):
            self._byte_arrays.add(name.removeprefix("."))

    def _also_named(self, function: str, name: str) -> None:
        self._other_names.setdefault(function, set()).add(name.removeprefix("."))

    def add(self, code: PythonCode, holder: Node | None, node: Node, method: str = "") -> None:
        """Something is put into what ``holder`` stands for."""
        while holder is not None and holder.type == "subscript":
            holder = holder.child_by_field_name("value")
        name = _name_in(code, holder)
        if name and name not in _OWN_OBJECT:  # each class has another one
            use = _ADDS.get(method, "value")
            value = _Value(code, node, self._scope(node), use)
            self._added.setdefault(name, {}).setdefault(value.scope, []).append(value)

    def share(self, names: Iterable[str]) -> None:
        self._shared.update(names)

    def imported(self, name: str, first_name: str, is_from_package: bool) -> None:
        (self._from_package if is_from_package else self._from_others).add(name)
        self._first_names[name] = first_name

    def give_back(self, code: PythonCode, node: Node) -> None:
        """The value of ``return`` or ``yield``."""
        scope = self._scope(node)
        self._scopes[scope].given_back.append(_Value(code, node, scope))

    def call(self, code: PythonCode, node: Node) -> None:
        value = _Value(code, node, self._scope(node))
        self._scope_of[node.id] = value.scope
        name = _called(code, node)
        for called in self._classes_made(value) if name == "__init__" else (name or "__call__",):
            self._calls.setdefault(called, []).append(value)
        self._put_somewhere(value, name)
        if name in _CALL_FOR_EACH or name in _CALL_ONCE or name in _REPLACE:
            positional, named = _arguments(value)
            for argument in (*positional, *named.values()):
                if function := _name_in(code, argument):
                    self._beside.setdefault(function.removeprefix("."), []).append(value)

    def _put_somewhere(self, call: _Value, name: str) -> None:
        """``print(text, file=object)`` and ``setattr(object, "name", value)``"""
        if name not in ("print", "setattr"):
            return
        positional, named = _arguments(call)
        if name == "print" and "file" in named:
            for node in positional:
                self.add(call.code, named["file"], node, "write")
        elif name == "setattr" and len(positional) == 3:
            attribute = self._strings.fold(call.code, positional[1]).only
            if attribute is not None:
                self.bind(f".{attribute.text}", call.code, positional[2])

    # Following values back

    def find(
        self, runs: Sequence[tuple[PythonCode, Node, Node]], deadline: Deadline
    ) -> tuple[set[int], set[int]]:
        """Of calls that run something, each with one expression it is given, those that run
        hidden code, by the number of their node. The second set has those of them for which a
        value that hides something is used. For the others, it is only words and templates, from
        which a library that writes its own code puts that together as well."""
        starts = []
        for code, call, given in runs:
            value = _Value(code, given, self._scope_of.get(call.id, _MODULE))
            starts.append((call.id, (self._key(value), _How.RUN)))
        leads_to: dict[_State, list[_State]] = {}  # the other way round: who gets the value
        amounts: dict[_State, int] = {}
        pending: list[_State] = [state for _, state in starts]
        seen = set(pending)
        steps = 0
        while pending:
            state = pending.pop()
            steps += 1
            if steps % STEPS_PER_CHECK == 0:
                deadline.check()
            amount, parts = self._behind(*state)
            if amount:
                amounts[state] = amount
            for part in parts:
                leads_to.setdefault(part, []).append(state)
                if part not in seen:
                    seen.add(part)
                    pending.append(part)
        unreadable = {
            state: amount for state, amount in amounts.items() if not self._is_readable(*state)
        }
        found, certain = (_all_led_to(given, leads_to) for given in (amounts, unreadable))
        return (
            {call for call, state in starts if state in found},
            {call for call, state in starts if state in certain},
        )

    def _is_readable(self, key: _Key, how: _How) -> bool:
        """Whether what is written there is too plain to hide something."""
        if not isinstance(key, int):
            return False  # data of another file, or a docstring
        value = self._values[key]
        node = value.node
        constant = self._strings.fold(value.code, node).only
        if constant is None and node.type in _CONTAINERS:
            items = (self._strings.fold(value.code, item).only for item in operands_of(node))
            constant = Constant(tuple(item for item in items if item is not None))
        if constant is None and node.type != "string":
            return False  # a long number, a docstring or data of another file
        if constant is None:  # the text around what is filled in
            parts = [part for part in node.named_children if part.type == "string_content"]
            constant = Constant("".join(map(value.code.text, parts)))
        return _is_plain_text(constant, how)

    def _key(self, value: _Value) -> _Key:
        self._values.setdefault(value.node.id, value)
        return value.node.id if value.use == "value" else (value.use, value.node.id, "")

    def _keys(self, values: Iterable[_Value]) -> list[_Key]:
        return [self._key(value) for value in values]

    def _states(self, value: _Value, nodes: Iterable[Node | None], how: _How) -> list[_State]:
        """The same for expressions next to one that is known."""
        return [
            (self._key(_Value(value.code, node, value.scope)), how)
            for node in nodes
            if node is not None
        ]

    def _behind(self, key: _Key, how: _How) -> tuple[int, list[_State]]:
        """How many hidden characters are written right here, and what else the value is made of."""
        if isinstance(key, int):
            return self._expression(self._values[key], how)
        kind, number, name = key
        keys: list[_Key] = []
        match kind:
            case "items":
                return 0, [(number, _ITEMS_OF.get(how, how))]
            case "joined":
                return 0, [(number, _How.PART if how == _How.RUN else how)]
            case "item":
                return 0, [(number, _ONE_ITEM.get(how, how))]
            case "name":
                return self._name(number, name, how)
            case "anywhere":
                keys = self._keys(self._bound_anywhere.get(name, ()))
            case "added elsewhere":
                for scope, values in self._added.get(name, {}).items():
                    if (scope, name) not in self._bound:
                        keys += self._keys(values)
                how = self._in_holder(name, how)
            case "argument":
                given = self._given_to(name)
                keys = self._keys([*given.at.get(number, ()), *given.unpacked])
            case "any argument":
                given = self._given_to(name)
                for values in (*given.at.values(), *given.named.values(), given.unpacked):
                    keys += self._keys(values)
            case "named argument":
                called, _, name = name.partition(" ")
                keys = self._keys(self._given_to(called).named.get(name, ()))
            case "beside":
                return 0, self._what_is_beside(name, how)
            case _:
                for function in self._named[name]:
                    keys += self._keys(self._scopes[function].given_back)
        return 0, [(key, how) for key in keys]

    def _name(self, scope: int, name: str, how: _How) -> tuple[int, list[_State]]:
        """Everything that a variable can have been given."""
        function = self._scopes[scope]
        is_bound = (scope, name) in self._bound
        found = self._keys(self._bound.get((scope, name), ()))
        if name in function.parameters:
            found += self._parameter(scope, name)
        elif not is_bound and scope != _MODULE:
            around = function.around
            while self._scopes[around].is_class:  # methods do not see the names of the class
                around = self._scopes[around].around
            found.append(("name", around, name))
        elif not is_bound:
            if name in self._from_others:
                return 0, []
            found.append(("anywhere", 0, name))
            if name in self._named:
                found.append(("function", 0, name))
            elif name == "__doc__" and how in _TEXTS_COUNT:
                return _ENOUGH, []
            elif name in self._from_package and name not in self._calls and how in _FULLY_HIDDEN:
                return _ENOUGH, []  # data in another file
        if name in self._shared:
            found.append(("anywhere", 0, name))
        if name in self._added:
            found.append(("added elsewhere", 0, name))
        added = self._keys(self._added.get(name, {}).get(scope, ()))
        into = self._in_holder(name, how)
        return 0, [(key, how) for key in found] + [(key, into) for key in added]

    def _in_holder(self, name: str, how: _How) -> _How:
        return _as_numbers(how) if name.removeprefix(".") in self._byte_arrays else how

    def _parameter(self, scope: int, name: str) -> list[_Key]:
        """What the calls of a function in this file give to one of its parameters."""
        function = self._scopes[scope]
        position = function.parameters[name]
        if position is not None and position < 0:
            return []  # the object that the method belongs to
        called = function.name
        if called == "__init__" and self._scopes[function.around].is_class:
            called = self._scopes[function.around].name
        return [
            ("beside", 0, called),
            ("named argument", 0, f"{called} {name}"),
            ("any argument", 0, called) if position is None else ("argument", position, called),
        ]

    def _given_to(self, name: str) -> _Given:
        given = self._given.get(name)
        if given is None:
            given = self._given[name] = _Given()
            other_names = self._other_names.get(name, ())
            for call in (c for n in (name, *other_names) for c in self._calls.get(n, ())):
                positional, named = _arguments(call)
                names_class = _name_in(call.code, _object_of(call.node)) in self._classes
                for at, node in enumerate(positional):
                    value = _Value(call.code, node, call.scope)
                    given.at.setdefault(at, []).append(value)
                    if names_class:  # Class.method(object, argument)
                        given.at.setdefault(at - 1, []).append(value)
                    if node.type == "list_splat" or _called(call.code, call.node) in other_names:
                        given.unpacked.append(value)  # of a partial one, nobody knows which it is
                for key, node in named.items():
                    given.named.setdefault(key, []).append(_Value(call.code, node, call.scope))
        return given

    def _classes_made(self, call: _Value) -> Sequence[str]:
        """Of which classes ``super().__init__(argument)`` or ``Class.__init__`` can be."""
        base = _object_of(call.node)
        if base is not None and base.type != "call":
            return [_name_in(call.code, base).removeprefix(".")]
        around = self._scopes[self._scopes[call.scope].around]
        return around.bases if around.is_class else ()

    def _what_is_beside(self, name: str, how: _How) -> list[_State]:
        """``map(function, DATA)``"""
        found: list[_State] = []
        names = (name, *self._other_names.get(name, ()))
        for call in (c for n in names for c in self._beside.get(n, ())):
            is_each = _called(call.code, call.node) in _CALL_FOR_EACH
            positional, named = _arguments(call)
            nodes = [
                node
                for node in (*positional, *named.values())
                if _name_in(call.code, node).removeprefix(".") not in names
            ]
            found += self._states(call, nodes, _ITEMS_OF.get(how, how) if is_each else how)
        return found

    def _expression(self, value: _Value, how: _How) -> tuple[int, list[_State]]:
        code, node = value.code, value.node
        constant = self._strings.fold(code, node).only
        if constant is not None and not _is_byte_array(code, node):  # it can still be changed
            return self._amount(constant, how), []
        kind = node.type
        if kind == "identifier":
            return 0, [(("name", value.scope, code.name(node)), how)]
        if kind == "attribute":
            return self._attribute(value, how)
        if kind == "call":
            return 0, self._call(value, how)
        if kind == "subscript":
            return 0, self._subscript(value, how)
        if kind == "string":
            return self._filled_in(value, how)
        if kind == "lambda":
            return 0, [(("function", 0, _lambda_name(node)), how)]
        if kind == "integer":  # one with many digits, others are constants
            digits = node.end_byte - node.start_byte
            return min(digits // 3, _ENOUGH) if how in _FULLY_HIDDEN else 0, []
        if kind in ("binary_operator", "augmented_assignment"):
            return 0, self._operation(value, how)
        if kind == "list_splat":
            return 0, self._unpacked(value, how)
        if kind in _HAVE_VALUE:
            inner = node.child_by_field_name("value") or node.child_by_field_name("right")
            return 0, self._states(value, [inner], how)
        if kind == "conditional_expression":
            parts = operands_of(node)
            # Of two constants, the answer is one bit: '1' if letter == ' ' else '0'
            is_bit = all(self._is_constant(code, part) for part in parts[::2])
            is_data = is_bit and how in _FULLY_HIDDEN
            return 0, self._states(value, parts if is_data else parts[::2], how)
        if kind == "comparison_operator":
            found = self._states(value, operands_of(node), _How.DECODED)
            return 0, found if how in _FULLY_HIDDEN else []
        is_table = kind == "dictionary" and how in (_How.TEXTS, _How.PICKED, _How.LETTERS)
        if kind not in _HOLD_PARTS or is_table:
            return 0, []  # of a table with letters, what counts is what is looked up in it
        if kind not in _CONTAINERS:
            return 0, self._states(value, operands_of(node), how)
        if kind in _LOOPS:
            return 0, self._states(value, [node.child_by_field_name("body")], _each_made(how))
        nodes = operands_of(node)
        texts = [self._strings.fold(code, item).only for item in nodes]
        others = [item for item, text in zip(nodes, texts, strict=True) if text is None]
        together = Constant(tuple(text for text in texts if text is not None))
        return _amount_in(together, how), self._states(value, others, _ONE_ITEM.get(how, how))

    def _unpacked(self, value: _Value, how: _How) -> list[_State]:
        """``zip(*TEXTS)``: each item is an argument. In a list, they are items of that list."""
        inside = _without_parentheses(value.node.named_children[0])
        if value.node.parent is not None and value.node.parent.type == "argument_list":
            if inside.type in ("list", "tuple"):
                return self._states(value, operands_of(inside), how)
            how = _How.TEXTS if how == _How.APART else how
        return self._states(value, [inside], how)

    def _amount(self, constant: Constant, how: _How) -> int:
        """The same constant can be used by thousands of calls."""
        key = (id(constant), how)
        if key not in self._amounts:
            self._amounts[key] = (constant, _amount_in(constant, how))
        return self._amounts[key][1]

    def _operation(self, value: _Value, how: _How) -> list[_State]:
        node = value.node
        if is_sum(value.code, node):
            parts = sum_operands(value.code, node)  # not one by one: there can be thousands
            if how == _How.PART and self._has_text(value.code, parts):
                how = _How.RUN
            return self._states(value, parts, how)
        symbol = value.code.text(node.child_by_field_name("operator"))
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if symbol in _ARITHMETIC:
            if how in _NOT_FOR_NUMBERS:
                return []
            data = [n for n in (left, right) if not self._is_small_number(value.code, n)]
            return self._states(value, data, how)
        if symbol == "%":
            if how in _TAKEN_APART or how == _How.LETTERS:
                return self._states(value, [right], how)
            how = self._formatted(value.code, left, how)
        elif symbol == "+=" and how == _How.RUN:
            return self._states(value, [left], how) + self._states(value, [right], _How.PART)
        return self._states(value, [left, right], how)

    def _is_small_number(self, code: PythonCode, node: Node) -> bool:
        """Next to something else, it is a key or a size."""
        constant = self._strings.fold(code, node).only
        number = None if constant is None else constant.value
        return isinstance(number, int) and number.bit_length() <= _MAX_KEY_BITS

    def _filled_in(self, value: _Value, how: _How) -> tuple[int, list[_State]]:
        """``f"{name}"``"""
        if how == _How.PART and any(
            part.type == "string_content" for part in value.node.named_children
        ):
            how = _How.RUN
        amount = 0
        found: list[_State] = []
        for part in value.node.named_children:
            if part.type == "interpolation":
                form = part.child_by_field_name("format_specifier")
                is_character = form is not None and value.code.text(form).endswith("c")
                inside = [part.child_by_field_name("expression")]
                as_codes = _as_numbers(how, _How.CODES) if is_character else how
                found += self._states(value, inside, as_codes)
            elif part.type == "string_content" and how == _How.DECODED:
                amount += part.end_byte - part.start_byte
        return amount, found

    def _attribute(self, value: _Value, how: _How) -> tuple[int, list[_State]]:
        base = value.node.child_by_field_name("object")
        if self._is_imported(value, base):
            is_data = how in _FULLY_HIDDEN and self._is_imported(value, base, own=True)
            return _ENOUGH if is_data else 0, []
        name = value.code.name(value.node.child_by_field_name("attribute"))
        if name in _ABOUT_ITSELF and how in (*_TEXTS_COUNT, *_FULLY_HIDDEN):
            owner = _name_in(value.code, base)
            if owner in self._named or owner in _OWN_OBJECT:
                return _ENOUGH, []
        found: list[_Key] = []
        if f".{name}" in self._bound_anywhere:
            found.append(("anywhere", 0, f".{name}"))
        if f".{name}" in self._added:
            found.append(("added elsewhere", 0, f".{name}"))
        if name in self._named:
            found.append(("function", 0, name))
        if found:
            return 0, [(key, how) for key in found]
        return 0, self._states(value, [base], how)

    def _subscript(self, value: _Value, how: _How) -> list[_State]:
        base = [value.node.child_by_field_name("value")]
        keys = value.node.children_by_field_name("subscript")
        steps = [key for key in keys if [child.type for child in key.children].count(":") > 1]
        if steps:  # [::-1]
            order = {_How.RUN: _How.APART, _How.PART: _How.APART, _How.PARTS: _How.PICKED}
            return self._states(value, base, order.get(how, how))
        if all(key.type == "slice" or self._is_constant(value.code, key) for key in keys):
            return self._states(value, base, how)
        return self._found_in(value, base, keys, how)

    def _is_constant(self, code: PythonCode, node: Node) -> bool:
        return self._strings.fold(code, node).only is not None

    def _found_in(
        self, value: _Value, tables: list[Node | None], keys: list[Node], how: _How
    ) -> list[_State]:
        """Something that is looked up in a table, which can be one of letters."""
        found = self._states(value, tables, _How.PICKED if how == _How.PART else how)
        if how in (_How.PART, _How.CODES, _How.DECODED):
            found += self._states(value, keys, _How.KEY)
        return found

    def _call(self, value: _Value, how: _How) -> list[_State]:
        call = self._describe(value)
        if call.name in self._named:
            found: list[_State] = [(("function", 0, call.name), how)]
            if call.name in self._classes:
                found += self._states(value, call.arguments(), how)
            return found
        if call.name in _GIVE_A_POSITION and call.owner is not None:
            return self._position_in(call, how)
        if call.name in _LOOK_UP and call.positional:
            is_table = call.owner is not None or call.name in ("getattr", "getitem")
            return self._looked_up(call, how) if is_table else []
        table = _table_given(value.code, call)
        if table is not None:
            how = _How.PART if how == _How.PARTS else how
            return self._found_in(value, [table], call.positional[1:], how)
        special = self._special_method(call)
        found = [(("function", 0, special), how)] if special else []
        if call.name in _CALL_FOR_EACH:
            found += self._states(value, call.positional[:1], _each_made(how))
        done = self._done_by(call, how)
        if done is None:
            return found
        return found + self._states(value, self._part_of_result(call, how, done), done)

    def _special_method(self, call: _Call) -> str:
        """What ``object(argument)`` or ``str(object)`` calls if it is of a class in this file."""
        code = call.value.code
        if call.name == "str":
            name, of = "__str__", next(iter(call.positional), None)
        else:
            name, of = "__call__", call.value.node.child_by_field_name("function")
        if name not in self._named:  # the class can have it from one that is not in this file
            return ""
        if of is not None and of.type == "call":
            made_by = {_called(code, of)}
        else:
            made_by = self._made_by.get(_name_in(code, of).removeprefix("."), set())
        return "" if made_by.isdisjoint(self._classes) else name

    def _describe(self, value: _Value) -> _Call:
        code = value.code
        function = _without_parentheses(value.node.child_by_field_name("function"))
        owner = _object_of(value.node)
        in_module = owner is not None and self._is_imported(value, owner)
        positional, named = _arguments(value)
        name = _called(code, value.node)
        return _Call(
            value,
            self._first_names.get(name, name) if owner is None else name,
            function if owner is None else None,
            None if in_module else owner,
            self._functions_at(code, function)[0],
            self._is_imported(value, function, own=True),
            positional,
            named,
        )

    def _position_in(self, call: _Call, how: _How) -> list[_State]:
        """``table.index(letter)``"""
        if how not in _FULLY_HIDDEN or not call.positional:
            return []
        if self._is_constant(call.value.code, call.positional[0]):
            return []
        found = self._states(call.value, [call.owner], _How.PICKED)
        return found + self._states(call.value, call.positional[:1], _How.DECODED)

    def _looked_up(self, call: _Call, how: _How) -> list[_State]:
        """``table.get(key, default)`` or ``getattr(object, name, default)``"""
        given = [node for node in (call.owner, *call.positional) if node is not None]
        table, key, default = given[:1], given[1:2], given[2:]
        found = self._states(call.value, default, how)
        is_known = all(self._is_constant(call.value.code, node) for node in key)
        if is_known or call.name == "getattr":
            return found + self._states(call.value, table, how)
        # What is taken out can be used only once, so that is no table of letters.
        return found + self._found_in(call.value, table, [] if call.name == "pop" else key, how)

    def _done_by(self, call: _Call, how: _How) -> _How | None:
        """What a function outside of this file does with what it is given, None if its result says
        nothing about that."""
        code, name, known = call.value.code, call.name, call.known
        is_hidden = how in _FULLY_HIDDEN
        if name in _GIVE_SOMETHING_ELSE:
            return None
        if name == "range" and how in (_How.KEY, _How.LETTERS):
            return None  # all of a table in its own order
        if name in _RUN_A_COMMAND:
            return _How.RUN
        if name in _MEASURE:
            return _How.DECODED if how in (_How.CODES, _How.DECODED) else None
        if name in _GIVE_A_NUMBER:
            return _How.DECODED if is_hidden else None
        if name in _CODEC_FUNCTIONS:
            return self._done_by_codec(call, how)
        if known & _FROM_NUMBERS:
            return _as_numbers(how, _How.CODES)
        if name in _GIVE_BYTES:
            return _as_numbers(how)
        if known & _DECODERS or _DECODING_NAME_RE.search(name):
            return _How.DECODED
        if name in _CALL_FOR_EACH and call.positional:
            done = self._done_to_each(code, call.positional[0], how)
            if done != how:
                return done
        if name == "format":
            if call.owner is not None:
                return self._formatted(code, call.owner, how)
            forms = [self._strings.fold(code, node).only for node in call.positional[1:]]
            is_character = any(form is not None and form.text.endswith("c") for form in forms)
            return _as_numbers(how, _How.CODES) if is_character else how
        if name == "join":
            return self._joined(call, how)
        if name in ("pop", "popleft") and how == _How.PART:
            return _How.APART
        if name in _CUT and how in (_How.PARTS, _How.APART):  # what was between the parts is gone
            return _How.APART if how == _How.PARTS else _How.RUN
        if name in _CHANGE_THE_ITEMS and how == _How.PARTS:
            return _How.PICKED
        if how <= _How.PARTS and call.is_in_package:
            return _How.ELSEWHERE
        return how

    def _done_by_codec(self, call: _Call, how: _How) -> _How:
        """``text.encode(encoding)``, ``bytes(text, encoding)`` or ``bytes(numbers)``"""
        encoding = call.named.get("encoding")
        if encoding is None:
            encoding = next(iter(call.positional[0 if call.owner is not None else 1 :]), None)
        if encoding is None and call.known & _FROM_NUMBERS:
            return _as_numbers(how, _How.CODES if call.name == "bytearray" else _How.NUMBERS)
        if encoding is not None and (
            call.name == "bytearray" or not self._is_plain(call.value.code, encoding)
        ):
            return _How.DECODED
        if how in _FULLY_HIDDEN:  # characters as numbers
            return _How.RUN if how == _How.NUMBERS else _How.DECODED
        return how

    def _done_to_each(self, code: PythonCode, function: Node, how: _How) -> _How | None:
        """``map(chr, numbers)``"""
        known = self._functions_at(code, function)[0]
        name = _name_in(code, function).removeprefix(".")
        if name in _GIVE_A_NUMBER or name in _GIVE_A_POSITION:
            return _How.DECODED if how in _FULLY_HIDDEN else None
        if known & _FROM_NUMBERS:
            return _as_numbers(how, _How.CODES)
        if known & _DECODERS or (name not in self._named and _DECODING_NAME_RE.search(name)):
            return _How.DECODED
        if name == "join" and how in (_How.PART, _How.PARTS):
            return _How.APART
        if name == "" and how in _FULLY_HIDDEN:  # partial(operator.xor, 7)
            return _How.DECODED
        return how

    def _joined(self, call: _Call, how: _How) -> _How:
        """``"".join(parts)``"""
        if how == _How.APART:
            return _How.TEXTS
        if how > _How.PARTS:
            return how
        owner = call.owner
        between = None if owner is None else self._strings.fold(call.value.code, owner).only
        is_glued = between is not None and not between.value
        return _How.PARTS if is_glued else _How.RUN

    def _part_of_result(self, call: _Call, how: _How, done: _How) -> list[Node | None]:
        """Which of the things that a function is given can be in what it gives back."""
        name, positional = call.name, call.positional
        if call.owner is None and name in _WITH_PATTERN and len(positional) > 1:
            is_shell = name == "split" and positional[0].type not in _WORDS
            positional = positional if is_shell else positional[1:]
        if name == "compile":
            is_code = "builtins.compile" in call.known
            return [*positional[:1], call.named.get("source")] if is_code else []
        if call.owner is not None and name in _TRIM:
            return [call.owner, *(positional if name == "split" else ())]  # pattern.split(text)
        if done in _TAKEN_APART:
            if name in ("format", "sub"):
                return [*positional[0 if name == "format" else 1 :]]
            if name == "replace":
                return [call.owner]
            found = [call.function, call.owner, *positional]
            if name in _GIVE_THE_TEXT:
                return found
            return [node for node in found if node is None or node.type not in _WORDS]
        found = [call.function, call.owner, *positional, *call.named.values()]
        if done in (_How.NUMBERS, _How.CODES) and done == how:  # sizes and limits
            return [node for node in found if node is None or node.type != "integer"]
        return found

    def _is_imported(self, value: _Value, node: Node, own: bool = False) -> bool:
        """Whether it is a module or something in one, with ``own`` one of this package."""
        for _ in range(_MAX_DOTS):
            if node.type != "attribute":
                break
            node = node.child_by_field_name("object")
        if node.type != "identifier":
            return False
        name = value.code.name(node)
        if (value.scope, name) in self._bound:
            return False
        return name in self._from_package or (not own and name in self._from_others)

    def _is_plain(self, code: PythonCode, encoding: Node) -> bool:
        """Whether letters stay as they are in the encoding, as far as one can tell."""
        name = self._strings.fold(code, encoding).only
        if name is None:
            is_known = encoding.type == "call" and _called(code, encoding) not in self._named
            return is_known or encoding.type in ("identifier", "attribute")
        return _PLAIN_ENCODING_RE.match(_normalized(name.text)) is not None

    def _grows(self, code: PythonCode, node: Node, name: str) -> bool:
        """Whether a variable is given its own value with something right before or after it."""
        if node.type == "binary_operator":
            parts = sum_operands(code, node) if is_sum(code, node) else []
        elif node.type == "string":
            parts = [part.child_by_field_name("expression") for part in node.named_children]
        else:
            parts = []
        return any(_name_in(code, part) == name for part in parts)

    def _has_text(self, code: PythonCode, parts: Sequence[Node]) -> bool:
        """Whether one of them says what it is."""
        texts = [self._strings.fold(code, part).only for part in parts if part.type in _WORDS]
        return any(text is not None and text.text for text in texts)

    def _formatted(self, code: PythonCode, template: Node, how: _How) -> _How:
        """What is done with something that is filled in, if ``how`` is done with the result."""
        template = _without_parentheses(template)
        is_operation = template.type == "binary_operator"
        if is_operation and code.text(template.child_by_field_name("operator")) == "*":
            template = template.child_by_field_name("left")  # "%c" * len(numbers)
        constant = self._strings.fold(code, template).only
        text = "" if constant is None else constant.text
        if _CHARACTER_FORMAT_RE.search(text):
            return _as_numbers(how, _How.CODES)
        has_more = _PLACE_RE.sub("", text) != ""
        return _How.RUN if has_more and how in (_How.PART, _How.PARTS) else how


_FULLY_HIDDEN = (_How.NUMBERS, _How.CODES, _How.DECODED)
_TAKEN_APART = (_How.APART, _How.TEXTS, _How.PICKED)
_NOT_FOR_NUMBERS = (_How.RUN, _How.PART, _How.PARTS, *_TAKEN_APART, _How.ELSEWHERE)
_TEXTS_COUNT = (*_TAKEN_APART, _How.LETTERS, _How.DECODED)


def _as_numbers(how: _How, kind: _How = _How.NUMBERS) -> _How:
    """What is done with the numbers of which something is made, if ``how`` is done with that."""
    return max(how, kind)


def _each_made(how: _How) -> _How:
    """The same for one item of a list that is made here, such as a letter."""
    return _How.CODES if how == _How.NUMBERS else _ONE_ITEM.get(how, how)


def _name_in(code: PythonCode, node: Node | None) -> str:
    """The name of a variable or a lambda, or of an attribute with a dot in front."""
    if node is None:
        return ""
    if node.type == "identifier":
        return code.name(node)
    if node.type == "attribute":
        return f".{code.name(node.child_by_field_name('attribute'))}"
    return _lambda_name(node) if node.type == "lambda" else ""


def _lambda_name(node: Node) -> str:
    return f"<lambda-{node.id}>"


def _without_parentheses(node: Node) -> Node:
    while node.type == "parenthesized_expression" and len(node.named_children) == 1:
        node = node.named_children[0]
    return node


def _object_of(call: Node) -> Node | None:
    """What the method that is called belongs to."""
    function = _without_parentheses(call.child_by_field_name("function"))
    return function.child_by_field_name("object") if function.type == "attribute" else None


def _called(code: PythonCode, call: Node) -> str:
    function = _without_parentheses(call.child_by_field_name("function"))
    return _name_in(code, function).removeprefix(".")


def _arguments(call: _Value) -> tuple[list[Node], dict[str, Node]]:
    arguments = call.node.child_by_field_name("arguments")
    if arguments is None:
        return [], {}
    if arguments.type == "generator_expression":
        return [arguments], {}
    positional, named = [], {}
    for node in operands_of(arguments):
        if node.type == "keyword_argument":
            name = call.code.name(node.child_by_field_name("name"))
            named[name] = node.child_by_field_name("value")
        else:
            positional.append(node)
    return positional, named


def _table_given(code: PythonCode, call: _Call) -> Node | None:
    """``table`` in ``map(table.get, keys)``"""
    function = call.positional[0] if call.name == "map" and call.positional else None
    if _name_in(code, function) not in (".get", ".__getitem__"):
        return None
    return function.child_by_field_name("object")


def _is_byte_array(code: PythonCode, node: Node) -> bool:
    """``bytearray()`` or ``array("B")``"""
    if node.type != "call":
        return False
    name = _called(code, node)
    given = _arguments(_Value(code, node, _MODULE))[0]
    return name == "bytearray" or (name == "array" and bool(given) and given[0].type == "string")


def _normalized(encoding: str) -> str:
    return encoding.lower().replace("-", "_").replace(" ", "_")


def _amount_in(constant: Constant, how: _How) -> int:
    """How many hidden characters there are in it, up to as many as matter."""
    value = constant.value
    if how <= _How.PARTS or how in (_How.KEY, _How.ELSEWHERE):
        if _is_unreadable(constant):
            return _ENOUGH
        if how != _How.ELSEWHERE or not isinstance(value, tuple):
            return 0
        numbers = sum(isinstance(item.value, int) for item in value)
        return _ENOUGH if numbers >= _MIN_NUMBERS else 0
    if how in _TAKEN_APART and not _has_signs_of_code(constant):
        return 0
    if how in (*_TAKEN_APART, _How.LETTERS) and _is_prose(constant.text):
        return 0
    if isinstance(value, tuple):
        if how == _How.APART:
            how = _How.RUN  # that was about the order of the items
        elif how == _How.TEXTS:
            long = sum(_amount_in(item, _How.APART) for item in value)
            return min(long + _amount_in(constant, _How.PICKED), _ENOUGH)
        elif how in (_How.PICKED, _How.LETTERS):
            longest = _MAX_PIECE_CHARS if how == _How.PICKED else _MAX_LETTER_CHARS
            sizes = [_size_of(item) for item in value]
            return min(sum(size for size in sizes if size <= longest), _ENOUGH)
        amount = 0
        for item in value:
            amount += _amount_in(item, how)
            if amount >= _ENOUGH:
                break
        return amount
    if isinstance(value, str) and how in (_How.NUMBERS, _How.CODES):
        return _ENOUGH if _NUMBERS_RE.match(value) else 0
    if isinstance(value, bytes) and how == _How.NUMBERS:
        return _ENOUGH if _is_unreadable(constant) else 0  # they are used as they are
    if isinstance(value, str | bytes):
        is_setting = len(value) <= _MAX_SETTING_CHARS and _normalized(constant.text) in _SETTINGS
        is_short = how in (*_TAKEN_APART, _How.LETTERS) and len(value) < _MIN_PIECE_CHARS
        if is_setting or is_short:
            return 0
        return min(len(value), _ENOUGH)
    if isinstance(value, int) and how in _FULLY_HIDDEN:
        return min(max(1, value.bit_length() // 8), _ENOUGH)
    return 0


def _all_led_to(
    amounts: Mapping[_State, int], leads_to: Mapping[_State, Sequence[_State]]
) -> set[_State]:
    """What gets these values, if they are long enough to hide something."""
    # All together, because a text can be cut into any number of pieces.
    if sum(amounts.values()) < _ENOUGH:
        return set()
    found, pending = set(amounts), list(amounts)
    while pending:
        for state in leads_to.get(pending.pop(), ()):
            if state not in found:
                found.add(state)
                pending.append(state)
    return found


def _is_plain_text(constant: Constant, how: _How) -> bool:
    """Whether it is words or a template. Code that was turned into something else is longer, or
    has signs in it, unless it is cut into pieces that are stored one by one."""
    value = constant.value
    if isinstance(value, int):
        return 0 <= value < _FIRST_PRINTABLE  # a position or a size, not a character
    if isinstance(value, tuple):
        if sum(isinstance(piece.value, int) for piece in value) >= _MIN_NUMBERS:
            return False
        # Short pieces say nothing one by one.
        together = Constant("".join(piece.text for piece in value))
        if len(together.text) > _MAX_SETTING_CHARS or _is_unreadable(together):
            return False
        return all(_is_plain_text(piece, how) for piece in value)
    if _is_unreadable(constant):
        return False
    text = constant.text
    if how in _TAKEN_APART and not (_ACTING_SIGNS & set(text) or set("import") <= set(text)):
        return True  # in no order does it call, start or load something
    if len(text) > _MAX_TEMPLATE_CHARS:
        return False
    text = _FILLED_IN_RE.sub("", text)
    return len(text) <= _MAX_SIGNS or (
        len(text) <= _MAX_SETTING_CHARS and _PLAIN_WORDS_RE.fullmatch(text) is not None
    )


def _size_of(piece: Constant) -> int:
    return 1 if isinstance(piece.value, int) else len(piece.text)


def _is_prose(text: str) -> bool:
    words = text.split()
    plain = sum(word.strip(".,:;()").isalpha() for word in words)
    return len(words) >= _MIN_WORDS and plain / len(words) > _MIN_PLAIN_SHARE


def _has_signs_of_code(constant: Constant) -> bool:
    """Whether code or a command can be in it. Another order does not change the characters."""
    if isinstance(constant.value, tuple):
        return any(map(_has_signs_of_code, constant.value))
    return _SIGNS_RE.search(constant.text) is not None


def _is_unreadable(constant: Constant) -> bool:
    """Whether a reader of the source does not see what the constant says."""
    if isinstance(constant.value, tuple):
        return any(map(_is_unreadable, constant.value))
    text = constant.text
    if len(text) < _MIN_UNREADABLE_CHARS:
        return False
    return (
        constant.was_encoded
        or _NUMBERS_RE.match(text) is not None
        or hides_text_in_escapes(text)
        or bool(encoded_payload(text))
    )
