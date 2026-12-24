"""Find behaviour in Python source with a syntax tree, so comments never count as code.

What is looked for are names of modules and functions (``py_names``), under whatever name the file
uses them (``py_flow``), also if it only has that name or the code in a string (``py_lookups``).
Strings also count if they hold an address, the path of a credential file or something encoded
(``encoded``). The source is untrusted text; it is never compiled or run, also not with Python's own
``ast``, which refuses the Python 2 code that many packages still carry.

tree-sitter is error tolerant: a file with syntax errors still gives a tree. Such a tree can take
code for a string, so the file gets the pattern pass (``py_patterns``) as well. Files over the size
cap get only that, and so do files in which the parser would take quadratic time.

At the deadline of the scan the analysis of a file stops and gives what it has found so far.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass, field

import tree_sitter_python
from tree_sitter import Language, Node

from ..deadline import NO_DEADLINE, Deadline, OutOfTime
from .encoded import binary_payload, encoded_payload, hides_text_in_escapes
from .patterns import public_ipv4_literals, sensitive_paths
from .py_flow import CALLED, CALLED_EMPTY, ITEM, RELATIVE, Chain, NameFlow, Use
from .py_lookups import Lookups, name_of
from .py_names import CAPABILITIES, plain_name
from .py_patterns import find_names
from .py_source import read_source
from .py_strings import PythonCode, decode_escapes, is_sum, operands_of, telling_words
from .schema import (
    KIND_PY_DYNAMIC_CODE,
    KIND_PY_DYNAMIC_NAME,
    KIND_PY_ESCAPED_TEXT,
    KIND_PY_HIDDEN_NAME,
    KIND_PY_IMPORT,
    KIND_PY_IP,
    KIND_PY_NAME,
    KIND_PY_PAYLOAD,
    KIND_PY_SENSITIVE_PATH,
    Capability,
    Observation,
)
from .syntax_tree import STEPS_PER_CHECK, Excerpts, SourceParser, in_time

# Enough to show a behaviour without storing every use of a name.
MAX_OBSERVATIONS_PER_DETAIL = 5
# Beyond this, only the first sighting of a capability is still added.
MAX_OBSERVATIONS_PER_FILE = 200
# Names are resolved once a file has been read, also if the time ran out while reading it.
_LAST_STEP_S = 5.0

_PARSER = SourceParser(Language(tree_sitter_python.language()))

# At each line of a comment, and of a statement continued by backslashes, the parser looks ahead to
# the end of the whole run of such lines. The product of lines and characters is what it reads:
# this much takes some three seconds. A comment of 1,000 full lines comes to a third of it.
_MAX_LOOKAHEAD = 300_000_000
# The same goes for "\N{", the start of the name of a character: it is read to the next "}".
_CHARACTER_NAMES_RE = re.compile(r"\\N\{[^}]*+")
# Only from the start of a line: from every space of a long line, it would take quadratic time.
_SKIPPED_LINES_RE = re.compile(r"^(?:[ \t\f]*+(?:#[^\n]*+|\\)?\n)++", re.MULTILINE)

# Expressions that give one of the values inside them.
_TRANSPARENT = frozenset(
    {
        "parenthesized_expression",
        "conditional_expression",
        "boolean_operator",
        "expression_list",
        "tuple",
        "list",
        "set",
        "dictionary",
        "pair",
        "list_splat",
        "await",
        "list_comprehension",
        "set_comprehension",
        "dictionary_comprehension",
        "generator_expression",
    }
)
# Of these, only the part in front of "for".
_COMPREHENSIONS = frozenset(kind for kind in _TRANSPARENT if kind.endswith("comprehension")) | {
    "generator_expression"
}
_ASSIGNMENTS = frozenset({"assignment", "named_expression"})
# Expressions whose value depends on what is called, or on the key.
_RESULTS = frozenset({"call", "subscript"})
# What is done with a result that no name for it says.
_GOES_ON = frozenset({Use.NAMED, Use.CALLED, Use.CALLED_EMPTY})
# These only ask about an object, so it goes nowhere from there.
_ASKING = frozenset({"hasattr", "isinstance", "issubclass", "id", "type"})

# With other code, names or constants, a function that looks harmless does anything:
# ``f.__code__.replace(co_names=...)``.
_CODE_PARTS = frozenset({"co_code", "co_names", "co_consts"})

# Stands for a value that is put into a string when the program runs.
_UNKNOWN_PART = "\N{OBJECT REPLACEMENT CHARACTER}"
# Methods and functions that put a string together, as far as ``py_strings`` knows them.
_STRING_METHODS = frozenset({"join", "replace", "format", "encode", "lower", "strip", "str"})
# A name is short, and code is looked at where it is run.
_MAX_ESCAPED_NAME_CHARS = 200
_MIN_CHARACTER_CODES = 24
# Measurements can spell "os" or "sh" by chance.
_MIN_TELLING_CHARS = 4
_TEXT_CODES = frozenset({9, 10, 13, *range(32, 127)})
_MIN_COMMENT_CHARS = 64

# Code from strings, for a whole file: how many pieces, and how long together. A few characters of
# source can ask for any amount: exec("a;" * 10**6).
_MAX_INNER_TEXTS = 1000
_MAX_INNER_CHARS = 500_000

# Names that no one can tell apart: hexadecimal numbers, and long rows of similar letters.
_MANGLED_RE = re.compile(
    r"_0x[0-9a-fA-F]{3,}|(?=.*O)(?=.*0)[O0o_]{8,}|(?=.*l)(?=.*[I1])[Il1i_]{8,}|_{6,}"
)
# The examples in a documentation string, which "doctest" runs.
_RUNS_EXAMPLES_RE = re.compile(
    r"testmod|run_docstring_examples|DocTest(?:Suite|Finder|Parser)|testsource|debug_src"
)
_EXAMPLE_RE = re.compile(r"^[ \t]*+(?:>>>|\.\.\.) ?(.*+)$", re.MULTILINE)
# Hardly any text but code says this, whoever runs it.
_IMPORT_CALL_RE = re.compile(r"\b__import__\s*+\(")
# Written in a string, one of these is there to be looked up: "os.system" or "os:system".
_DOTTED_NAMES = {
    written: name
    for name, capability in CAPABILITIES.items()
    if capability in (Capability.PROCESS, Capability.DYNAMIC_CODE) and "." in name
    for written in (name, ":".join(name.rsplit(".", 1)))
} | {"PYTHONBREAKPOINT": "sys.breakpointhook"}  # a variable with the name of what it calls

_NAME_KINDS = {
    Capability.DYNAMIC_CODE: KIND_PY_DYNAMIC_CODE,
    Capability.DYNAMIC_NAME: KIND_PY_DYNAMIC_NAME,
}
_KINDS_WITH_NAMES = frozenset(
    {KIND_PY_IMPORT, KIND_PY_NAME, KIND_PY_HIDDEN_NAME, *_NAME_KINDS.values()}
)


@dataclass(slots=True)
class PythonAnalysis:
    path: str
    method: str  # "ast" or "regex"
    had_errors: bool = False  # the tree may take code for something else
    # The encoding the file names, if the text could not be read in it: what was analysed may
    # then not be the code that runs.
    unread_encoding: str = ""
    observations: list[Observation] = field(default_factory=list)
    _counts: dict[tuple[str, str], int] = field(default_factory=dict)
    _capabilities: set[Capability] = field(default_factory=set)

    @property
    def uncertain(self) -> bool:
        """Whether the tree may not show all that the file does."""
        return self.had_errors or self.method == "regex" or bool(self.unread_encoding)

    def add(self, kind: str, row: int, excerpt: str, detail: str, capability: Capability) -> None:
        key = (kind, detail if kind in _KINDS_WITH_NAMES else "")
        count = self._counts.get(key, 0)
        if count >= MAX_OBSERVATIONS_PER_DETAIL:
            return
        if len(self.observations) >= MAX_OBSERVATIONS_PER_FILE and capability in self._capabilities:
            return
        self._counts[key] = count + 1
        self._capabilities.add(capability)
        self.observations.append(
            Observation(kind, self.path, row + 1, excerpt, detail=detail, capability=capability)
        )


def analyse_python(
    path: str, raw: bytes, *, use_tree: bool = True, deadline: Deadline = NO_DEADLINE
) -> PythonAnalysis:
    """Analyse the bytes of one file. With ``use_tree`` off, only the pattern pass is made."""
    source = read_source(raw)
    code = source.text
    excerpts = Excerpts(code)
    if use_tree and _parses_in_time(code):
        result = PythonAnalysis(path, "ast", unread_encoding=source.unread_encoding)
        try:
            with suppress(OutOfTime):  # what was found before is kept
                _analyse_tree(result, code, excerpts, deadline)
                if result.had_errors:
                    _analyse_patterns(result, code, excerpts, deadline)
            return _in_line_order(result)
        except (RecursionError, MemoryError, ValueError):
            pass
    result = PythonAnalysis(path, "regex", unread_encoding=source.unread_encoding)
    with suppress(OutOfTime):
        _analyse_patterns(result, code, excerpts, deadline)
    return _in_line_order(result)


def _in_line_order(result: PythonAnalysis) -> PythonAnalysis:
    result.observations.sort(key=lambda o: o.line)
    return result


def _parses_in_time(code: str) -> bool:
    lookahead = 0
    for run in _SKIPPED_LINES_RE.finditer(code):
        lookahead += code.count("\n", run.start(), run.end()) * (run.end() - run.start())
    for run in _CHARACTER_NAMES_RE.finditer(code):
        lookahead += code.count("\\N{", run.start(), run.end()) * (run.end() - run.start())
    return lookahead <= _MAX_LOOKAHEAD


def _add_names(
    result: PythonAnalysis, names: NameFlow, excerpts: Excerpts, deadline: Deadline
) -> None:
    if deadline.expired:
        deadline = Deadline(_LAST_STEP_S)
    known = {(o.line, o.detail) for o in result.observations}
    for name, row, imported in names.sightings(deadline):
        if (row + 1, name) not in known:
            known.add((row + 1, name))
            capability = CAPABILITIES[name]
            kind = KIND_PY_IMPORT if imported else _NAME_KINDS.get(capability, KIND_PY_NAME)
            result.add(kind, row, excerpts[row], name, capability)


def _check_text(result: PythonAnalysis, text: str, row: int, excerpts: Excerpts) -> None:
    for address in public_ipv4_literals(text):
        result.add(KIND_PY_IP, row, excerpts[row], address, Capability.IP_LITERAL)
    for path in sensitive_paths(text):
        result.add(KIND_PY_SENSITIVE_PATH, row, excerpts[row], path, Capability.SENSITIVE_PATH)


def _check_hiding(result: PythonAnalysis, written: str, row: int, excerpts: Excerpts) -> None:
    """Signs of hiding that a string shows, whether or not anything reads it."""
    if hides_text_in_escapes(written):
        result.add(KIND_PY_ESCAPED_TEXT, row, excerpts[row], "", Capability.ESCAPED_TEXT)
    if found := encoded_payload(written):
        result.add(KIND_PY_PAYLOAD, row, excerpts[row], found, Capability.ENCODED_PAYLOAD)


def _analyse_patterns(
    result: PythonAnalysis, code: str, excerpts: Excerpts, deadline: Deadline
) -> None:
    known = {(o.kind, o.line) for o in result.observations}
    names = NameFlow(judges_calls=False)
    try:
        find_names(code, names, deadline)
        for row, line in enumerate(in_time(code.split("\n"), deadline)):
            found = PythonAnalysis(result.path, "regex")
            _check_text(found, line, row, excerpts)
            _check_hiding(found, line, row, excerpts)
            if "\\" in line:
                _check_text(found, decode_escapes(line), row, excerpts)
            for o in found.observations:
                if (o.kind, o.line) not in known:
                    result.add(o.kind, row, o.excerpt, o.detail, o.capability)
    finally:
        _add_names(result, names, excerpts, deadline)


def _analyse_tree(
    result: PythonAnalysis, code: str, excerpts: Excerpts, deadline: Deadline
) -> None:
    source = code.encode("utf-8", "replace")
    tree = _PARSER.parse(source, deadline)
    result.had_errors = tree.root_node.has_error
    walk = _Walk(result, code, excerpts, deadline)
    try:
        walk.run(PythonCode(source, tree))
        walk.lookups.resolve()
    finally:
        _add_names(result, walk.names, excerpts, deadline)


class _Walk:
    """One pass over a syntax tree, and over those of the code that the file holds in strings.

    It is iterative, because hostile code can nest far deeper than Python can recurse. An
    expression inside another one, such as the parentheses of ``(a or b).c``, gets a name of its
    own when it is met, so that no part of the tree is gone through again for every level around it.
    """

    def __init__(
        self, result: PythonAnalysis, text: str, excerpts: Excerpts, deadline: Deadline
    ) -> None:
        self.result = result
        self.excerpts = excerpts
        self.deadline = deadline
        self.reads_documentation = "__doc__" in text
        self.sets_annotations = "__annotations__" in text
        self.runs_documentation = _RUNS_EXAMPLES_RE.search(text) is not None
        self.names = NameFlow()
        self.lookups = Lookups(self.names, self._report, self._chain_in, self._read_inner, deadline)
        self.strings = self.lookups.strings
        self.code: PythonCode  # the one that is being walked
        # The id of a node is its address, so no tree may be freed: the nodes of the next one could
        # get the same ids, and with them all that is known by id.
        self._codes: list[PythonCode] = []
        self._how: dict[int, Use] = {}  # by node: how the walk found out it is used
        self._named: set[str] = set()  # expressions that have a name of their own
        self._in_sum: set[int] = set()  # sums that are part of a longer one
        self._inner_texts = 0
        self._inner_chars = 0

    def run(self, code: PythonCode) -> None:
        self.code = code
        self._codes.append(code)
        stack = [code.tree.root_node]
        visited = 0
        while stack:
            node = stack.pop()
            visited += 1
            if visited % STEPS_PER_CHECK == 0:
                self.deadline.check()
            visit = _VISITS.get(node.type)
            stack.extend(reversed(node.named_children if visit is None else visit(self, node)))

    def _read_inner(self, text: str, row: int) -> bool | None:
        """Read a string as code of this file: whether it has no errors, None if it is not read."""
        self._inner_texts += 1
        self._inner_chars += len(text)
        if self._inner_texts > _MAX_INNER_TEXTS or self._inner_chars > _MAX_INNER_CHARS:
            return None
        if not _parses_in_time(text):
            return None
        source = text.encode("utf-8", "replace")
        tree = _PARSER.parse(source, self.deadline)
        self.run(PythonCode(source, tree, row))
        return not tree.root_node.has_error

    def _report(self, kind: str, row: int, detail: str, capability: Capability) -> None:
        self.result.add(kind, row, self.excerpts[row], detail, capability)

    # What is noted for each kind of node. Every method returns the nodes inside to visit next.

    def _identifier(self, node: Node) -> list[Node]:
        self._use((self._name(node),), node)
        return []

    def _attribute(self, node: Node) -> list[Node]:
        chain, base = self._chain(node)
        self._use(chain, node)
        return [] if base is None else [base]

    def _assignment(self, node: Node) -> list[Node]:
        target = node.child_by_field_name("left") or node.child_by_field_name("name")
        self._bind(node, target, _value_of(node))
        return node.named_children

    def _parameter(self, node: Node) -> list[Node]:
        """A default value, or an argument given by name."""
        name = node.child_by_field_name("name")
        self._bind(node, name, _value_of(node))
        return [child for child in node.named_children if child != name]

    def _loop(self, node: Node) -> list[Node]:
        left, right = (node.child_by_field_name(name) for name in ("left", "right"))
        self._bind(node, left, right, is_each=True)
        return node.named_children

    def _comparison(self, node: Node) -> list[Node]:
        for operand in node.named_children:
            self._how[operand.id] = Use.ASKED  # comparing gives it to nobody
        return node.named_children

    def _statement(self, node: Node) -> list[Node]:
        only = node.named_children
        if len(only) == 1:
            self._how[only[0].id] = Use.BOUND  # nor does a line of its own
            if only[0].type == "string":
                return self._string(only[0], is_read=self.reads_documentation)
        return only

    def _definition(self, node: Node) -> list[Node]:
        name = node.child_by_field_name("name")
        self._leave_open(name)
        return [child for child in node.named_children if child != name]

    def _parameters(self, node: Node) -> list[Node]:
        for child in node.named_children:
            self._leave_open(child)
        return [child for child in node.named_children if child.type != "identifier"]

    def _open_target(self, node: Node) -> list[Node]:
        """Where a name is given something that is not in the code: "with", "except", "case"."""
        self._leave_open(node)
        return node.named_children

    def _augmented(self, node: Node) -> list[Node]:
        left = node.child_by_field_name("left")
        self._leave_open(left)
        self.lookups.updated(self.code, left)
        return node.named_children

    def _exec(self, node: Node) -> list[Node]:
        """The statement of Python 2."""
        self.names.report("builtins.exec", self.code.row_of(node))
        return node.named_children

    def _keyword_pattern(self, node: Node) -> list[Node]:
        """``case object(system=run)``"""
        attribute, *rest = node.named_children
        self.names.use(("", self._name(attribute)), self.code.row_of(node))
        return rest

    def _name(self, node: Node) -> str:
        written = self.code.text(node)
        name = plain_name(written)
        is_disguised = name.isascii() and not written.isascii()
        if is_disguised or (written[:1] in ("_", "O", "o", "I", "l") and _is_mangled(written)):
            row = self.code.row_of(node)
            self._report(KIND_PY_HIDDEN_NAME, row, name[:40], Capability.MANGLED_NAMES)
        return name

    def _use(self, chain: Chain, node: Node) -> None:
        self.names.use(chain, self.code.row_of(node), self._how.pop(node.id, Use.NAMED))

    def _chain(self, node: Node) -> tuple[Chain, Node | None]:
        """The chain of an attribute, and what it starts with if that is not just a name."""
        parts = []
        base: Node | None = node
        while base is not None and base.type == "attribute":
            parts.append(self._name(base.child_by_field_name("attribute")))
            base = base.child_by_field_name("object")
        if base is None:
            return ("", *reversed(parts)), None
        if base.type == "identifier":
            return (self._name(base), *reversed(parts)), None
        self._how[base.id] = Use.BOUND
        return (self._name_of_expression(base), *reversed(parts)), base

    def _chain_in(self, code: PythonCode, node: Node) -> Chain:
        """The chain of any expression, also of one in another tree than the last."""
        self.code = code
        if node.type == "identifier":
            return (code.name(node),)
        if node.type == "attribute":
            return self._chain(node)[0]
        return (self._name_of_expression(node),)

    def _name_of_expression(self, node: Node) -> str:
        """A name for an expression that gives one of the values inside it, or ""."""
        if node.type in _RESULTS:
            return name_of(node)  # their own visit says what they give
        if node.type not in _TRANSPARENT and node.type != "named_expression":
            return ""
        name = name_of(node)
        if name not in self._named:
            self._named.add(name)
            self._flow(name, node)
        return name

    def _flow(self, name: str, node: Node) -> None:
        """Let ``name`` stand for whatever the expression can give."""
        pending = [(name, node)]
        while pending:
            name, node = pending.pop()
            kind = node.type
            if kind == "identifier":
                self.names.bind(name, (self.code.name(node),))
                self._how.setdefault(node.id, Use.BOUND)
            elif kind == "attribute":
                parts = []
                while node.type == "attribute":
                    self._how.setdefault(node.id, Use.BOUND)
                    parts.append(self.code.name(node.child_by_field_name("attribute")))
                    node = node.child_by_field_name("object")
                if node.type == "identifier":
                    self.names.bind(name, (self.code.name(node), *reversed(parts)))
                    continue
                inner = name_of(node)
                self.names.bind(name, (inner, *reversed(parts)))
                if inner not in self._named and node.type not in _RESULTS:
                    self._named.add(inner)
                    pending.append((inner, node))
            elif kind in _RESULTS:
                self._how.setdefault(node.id, Use.BOUND)
                self.names.bind(name, (name_of(node),))
            elif kind in _ASSIGNMENTS:
                # Its own visit gives this name to the value.
                self.names.bind(name, (f"={node.id}",))
            elif kind in _COMPREHENSIONS:
                pending.append((name, node.child_by_field_name("body")))
            elif kind in _TRANSPARENT:
                pending += [(name, child) for child in node.named_children]

    def _bind(
        self, node: Node, target: Node | None, value: Node | None, is_each: bool = False
    ) -> None:
        """Let each name in ``target`` stand for whatever ``value`` can give."""
        if target is None or value is None:
            return
        given = f"={node.id}"
        self._flow(given, value)
        self._bind_strings(target, value, is_each)
        pending = [target]
        while pending:
            part = pending.pop()
            if part.type in ("identifier", "attribute"):
                name = self.code.name(part.child_by_field_name("attribute") or part)
                self.names.bind(name, (given,))
                self._how[part.id] = Use.BOUND
                if name in _CODE_PARTS:
                    self.names.report("types.CodeType", self.code.row_of(part))
                if name.startswith("__") and name.endswith("__"):
                    # Python itself calls methods with such a name.
                    self.names.use((given,), self.code.row_of(part))
            elif part.type == "subscript":
                pending.append(part.child_by_field_name("value"))
            else:
                pending += part.named_children

    def _bind_strings(self, target: Node, value: Node, is_each: bool) -> None:
        """The same for the strings: which name is given which expression."""
        targets, values = [target], [value]
        if target.type in ("pattern_list", "tuple_pattern"):
            targets = operands_of(target)
            is_listed = value.type in ("expression_list", "tuple") and not is_each
            values = operands_of(value) if is_listed else []
        if len(targets) != len(values):
            for part in targets:
                self._leave_open(part)
            return
        for part, given in zip(targets, values, strict=True):
            if part.type == "identifier":
                self.strings.bind(self.code.name(part), self.code, given, is_each)
            elif part.type == "attribute":
                name = self.code.name(part.child_by_field_name("attribute"))
                if name == "cell_contents":  # f.__closure__[0].cell_contents is a variable
                    self.strings.leave_all_open()
                self.strings.bind(f".{name}", self.code, given, is_each)
                if self.code.text(part.child_by_field_name("object")) not in ("self", "cls"):
                    # The object can be this module, and the attribute one of its variables.
                    self.strings.bind(name, self.code, given, is_each)
            elif part.type == "subscript":  # globals()["name"] = ...
                self.lookups.stored(self.code, part, given, is_each)
            else:
                self._leave_open(part)

    def _leave_open(self, target: Node | None) -> None:
        """The names in ``target`` can be given any string."""
        pending = [target]
        while pending:
            part = pending.pop()
            if part is None:
                continue
            if part.type == "identifier":
                self.strings.leave_open(self.code.name(part))
            elif part.type in ("default_parameter", "typed_default_parameter"):
                pending.append(part.child_by_field_name("name"))
            elif part.type != "type":
                pending += part.named_children

    def _call(self, node: Node) -> list[Node]:
        function = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        given = [] if arguments is None else arguments.named_children
        empty = all(argument.type == "comment" for argument in given)
        how = self._how.pop(node.id, Use.NAMED)
        if function is None:
            return node.named_children
        self._how[function.id] = Use.CALLED_EMPTY if empty else Use.CALLED
        chain = self._chain_in(self.code, function)
        self.names.bind(name_of(node), (*chain, CALLED_EMPTY if empty else CALLED))
        self.lookups.call(self.code, node, chain, how)
        if how in _GOES_ON:
            self.names.use((name_of(node),), self.code.row_of(node), how)
        name = chain[-1]
        if name in _STRING_METHODS or "decode" in name or "hex" in name:
            self.lookups.built(self.code, node)
        if function.type == "identifier" and name in _ASKING:
            pending = list(given)
            while pending:
                argument = pending.pop()
                self._how[argument.id] = Use.ASKED
                if argument.type == "tuple":
                    pending += argument.named_children
        return node.named_children

    def _subscript(self, node: Node) -> list[Node]:
        how = self._how.pop(node.id, Use.NAMED)
        base = node.child_by_field_name("value")
        keys = node.children_by_field_name("subscript")
        if base is None:
            return node.named_children
        self._how.setdefault(base.id, Use.BOUND)
        self.names.bind(name_of(node), (*self._chain_in(self.code, base), ITEM))
        if how in _GOES_ON:
            self.names.use((name_of(node),), self.code.row_of(node), how)
        if len(keys) == 1:
            if keys[0].type == "slice":
                self.lookups.built(self.code, node)
            elif keys[0].type != "integer":
                self.lookups.key(self.code, node, how)
        return node.named_children

    def _operation(self, node: Node) -> list[Node]:
        symbol = self.code.text(node.child_by_field_name("operator"))
        if symbol in ("+", "%") and node.id not in self._in_sum:
            self.lookups.built(self.code, node)
            part = node
            while symbol == "+" and is_sum(self.code, part):
                part = part.child_by_field_name("left")
                self._in_sum.add(part.id)
        return node.named_children

    def _dotted(self, node: Node | None) -> Chain:
        if node is None:
            return ()
        return tuple(self._name(c) for c in node.named_children if c.type == "identifier")

    def _imported(self, node: Node) -> tuple[Chain, str | None]:
        """What one part of an import names, and the name it gets with "as"."""
        if node.type != "aliased_import":
            return self._dotted(node), None
        alias = node.child_by_field_name("alias")
        return self._dotted(node.child_by_field_name("name")), alias and self._name(alias)

    def _import(self, node: Node) -> list[Node]:
        for child in node.named_children:
            module, alias = self._imported(child)
            if not module:
                continue
            row = self.code.row_of(child)
            self.names.imports(module, row, alias)
            if alias is None:
                self.names.imports(module[:1], row, module[0])
            self.strings.leave_open(alias or module[0], is_import=True)
        return []

    def _import_from(self, node: Node) -> list[Node]:
        source = node.child_by_field_name("module_name")
        module: Chain = self._dotted(source)
        if source is not None and source.type == "relative_import":
            folder = next((c for c in source.named_children if c.type == "dotted_name"), None)
            module = (RELATIVE, *self._dotted(folder))
        if not module:
            return []
        for child in node.children_by_field_name("name"):
            name, alias = self._imported(child)
            if name:
                given = alias or name[-1]
                self.names.imports((*module, *name), self.code.row_of(child), given)
                self.strings.leave_open(given, is_import=True)
        if any(c.type == "wildcard_import" for c in node.named_children):
            self.names.imports_all(module, self.code.row_of(node))
            self.strings.leave_open("*", is_import=True)
        return []

    def _string(self, node: Node, is_read: bool = True) -> list[Node]:
        """Check the text of a string, and return the code inside it.

        Addresses and paths only count if something can read the string (``is_read``).
        """
        strings = [node]
        if node.type == "concatenated_string":
            strings = [c for c in node.named_children if c.type == "string"]
        row = self.code.row_of(node)
        inside: list[Node] = []
        text: list[str] = []
        has_escapes = False
        for string in strings:
            prefix = ""
            for part in string.named_children:
                if part.type == "string_start":
                    prefix = self.code.text(part).lower()
                    if "`" in prefix:
                        self.result.had_errors = True  # Python 2 runs what is in backticks
                elif part.type == "string_content":
                    written = self.code.text(part)
                    if "\\" in written and "r" not in prefix:
                        has_escapes = True
                        _check_hiding(self.result, written, row, self.excerpts)
                        written = decode_escapes(written, is_bytes="b" in prefix)
                    text.append(written)
                elif part.type == "interpolation":
                    text.append(_UNKNOWN_PART)
                    inside.append(part)
        value = "".join(text)
        if is_read:
            _check_text(self.result, value, row, self.excerpts)
            if known := _DOTTED_NAMES.get(value):
                self.names.report(known, row)
            if _IMPORT_CALL_RE.search(value) or (self.sets_annotations and "(" in value):
                self.lookups.text(value, row, is_code=False)
        found = encoded_payload(value)
        if not found and has_escapes:
            found = binary_payload(value.encode("latin-1", "replace"))
        if found:
            self._report(KIND_PY_PAYLOAD, row, found, Capability.ENCODED_PAYLOAD)
        is_built = bool(inside) or has_escapes or len(strings) > 1
        if is_built and len(value) <= _MAX_ESCAPED_NAME_CHARS:
            self.lookups.built(self.code, node)
        if self.runs_documentation and ">>>" in value:
            self.lookups.text("\n".join(_EXAMPLE_RE.findall(value)), row)
        return inside

    def _annotation(self, node: Node) -> list[Node]:
        """A type can be written as a string, which ``typing.get_type_hints`` runs."""
        pending = node.named_children
        while pending:
            child = pending.pop()
            if child.type in ("string", "concatenated_string", "binary_operator"):
                constant = self.strings.fold(self.code, child).only
                if constant and "(" in constant.text:
                    self.lookups.text(constant.text, self.code.row_of(child))
            elif child.type != "type":  # those have a visit of their own
                pending += child.named_children
        return node.named_children

    def _comment(self, node: Node) -> list[Node]:
        """A program can read its own comments."""
        is_long = node.end_byte - node.start_byte >= _MIN_COMMENT_CHARS
        if is_long and (found := encoded_payload(self.code.text(node))):
            row = self.code.row_of(node)
            self._report(KIND_PY_PAYLOAD, row, found, Capability.ENCODED_PAYLOAD)
        return []

    def _nothing(self, node: Node) -> list[Node]:
        """Names variables without reading them."""
        return []

    def _character_codes(self, node: Node) -> list[Node]:
        """``[105, 109, 112, ...]``: a text with its letters written as numbers."""
        children = node.named_children
        if len(children) < _MIN_CHARACTER_CODES or children[0].type != "integer":
            return children
        constant = self.strings.fold(self.code, node).only
        numbers = [item.value for item in constant.value] if constant else []
        if numbers and all(n in _TEXT_CODES for n in numbers if not isinstance(n, tuple)):
            text = "".join(chr(n) for n in numbers if isinstance(n, int))
            if any(len(word) >= _MIN_TELLING_CHARS for word in telling_words(text)):
                row = self.code.row_of(node)
                self._report(KIND_PY_PAYLOAD, row, "character codes", Capability.ENCODED_PAYLOAD)
        return children


# Kinds of nodes that are not listed only hold others.
_VISITS: Mapping[str, Callable[[_Walk, Node], list[Node]]] = {
    "identifier": _Walk._identifier,
    "attribute": _Walk._attribute,
    **dict.fromkeys(("string", "concatenated_string"), _Walk._string),
    "call": _Walk._call,
    "subscript": _Walk._subscript,
    **dict.fromkeys(_ASSIGNMENTS, _Walk._assignment),
    **dict.fromkeys(
        ("default_parameter", "typed_default_parameter", "keyword_argument"), _Walk._parameter
    ),
    **dict.fromkeys(("for_statement", "for_in_clause"), _Walk._loop),
    "augmented_assignment": _Walk._augmented,
    "binary_operator": _Walk._operation,
    "comparison_operator": _Walk._comparison,
    "expression_statement": _Walk._statement,
    **dict.fromkeys(("list", "tuple"), _Walk._character_codes),
    **dict.fromkeys(("function_definition", "class_definition"), _Walk._definition),
    **dict.fromkeys(("parameters", "lambda_parameters"), _Walk._parameters),
    **dict.fromkeys(("as_pattern_target", "case_pattern"), _Walk._open_target),
    "keyword_pattern": _Walk._keyword_pattern,
    "type": _Walk._annotation,
    "import_statement": _Walk._import,
    "import_from_statement": _Walk._import_from,
    "exec_statement": _Walk._exec,
    "comment": _Walk._comment,
    **dict.fromkeys(
        ("global_statement", "nonlocal_statement", "future_import_statement"), _Walk._nothing
    ),
}


def _value_of(node: Node) -> Node | None:
    return node.child_by_field_name("right") or node.child_by_field_name("value")


def _is_mangled(name: str) -> bool:
    return _MANGLED_RE.fullmatch(name[:_MAX_ESCAPED_NAME_CHARS]) is not None
