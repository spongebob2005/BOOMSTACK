"""Find behaviour in Python source with a syntax tree, so comments never count as code.

What is looked for are names of modules and functions (``py_names``), under whatever name the file
uses them (``py_flow``), and strings that hold an address or the path of a credential file. The
source is untrusted text; it is never compiled or run, also not with Python's own ``ast``, which
refuses the Python 2 code that many packages still carry.

tree-sitter is error tolerant: a file with syntax errors still gives a tree. Such a tree can take
code for a string, so the file gets the pattern pass (``py_patterns``) as well. Files over the size
cap get only that, and so do files in which the parser would take quadratic time.

At the deadline of the scan the analysis of a file stops and gives what it has found so far.
"""

from __future__ import annotations

import re
import unicodedata
from contextlib import suppress
from dataclasses import dataclass, field

import tree_sitter_python
from tree_sitter import Language, Node

from ..deadline import NO_DEADLINE, Deadline, OutOfTime
from .patterns import public_ipv4_literals, sensitive_paths
from .py_flow import RELATIVE, Chain, NameFlow, Use
from .py_names import CAPABILITIES, plain_name
from .py_patterns import find_names
from .py_source import read_source
from .schema import (
    KIND_PY_IMPORT,
    KIND_PY_IP,
    KIND_PY_NAME,
    KIND_PY_SENSITIVE_PATH,
    Capability,
    Observation,
)
from .syntax_tree import STEPS_PER_CHECK, Excerpts, SourceParser, in_time, node_text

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
    }
)
_ASSIGNMENTS = frozenset({"assignment", "named_expression"})
_BINDINGS = _ASSIGNMENTS | {"default_parameter", "typed_default_parameter", "keyword_argument"}
_LOOPS = frozenset({"for_statement", "for_in_clause"})
_DEFINITIONS = frozenset({"function_definition", "class_definition"})
_PARAMETERS = frozenset({"parameters", "lambda_parameters"})
# They name variables without reading them.
_NAMES_ONLY = frozenset(
    {"comment", "global_statement", "nonlocal_statement", "future_import_statement"}
)
# These only ask about an object, so it goes nowhere from there.
_ASKING = frozenset({"hasattr", "isinstance", "issubclass", "id", "type"})

_ESCAPE_RE = re.compile(
    r"\\(?:\n|x[0-9A-Fa-f]{2}|[0-7]{1,3}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|N\{[^{}\n]{1,100}\}|.)",
    re.DOTALL,
)
_SIMPLE_ESCAPES = {
    **{"\n": "", "\\": "\\", "'": "'", '"': '"', "a": "\a", "b": "\b", "f": "\f"},
    **{"n": "\n", "r": "\r", "t": "\t", "v": "\v"},
}
# Stands for a value that is put into a string when the program runs.
_UNKNOWN_PART = "\N{OBJECT REPLACEMENT CHARACTER}"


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
        key = (kind, detail if kind in (KIND_PY_IMPORT, KIND_PY_NAME) else "")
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
            kind = KIND_PY_IMPORT if imported else KIND_PY_NAME
            result.add(kind, row, excerpts[row], name, CAPABILITIES[name])


def _check_text(result: PythonAnalysis, text: str, row: int, excerpts: Excerpts) -> None:
    for address in public_ipv4_literals(text):
        result.add(KIND_PY_IP, row, excerpts[row], address, Capability.IP_LITERAL)
    for path in sensitive_paths(text):
        result.add(KIND_PY_SENSITIVE_PATH, row, excerpts[row], path, Capability.SENSITIVE_PATH)


def _analyse_patterns(
    result: PythonAnalysis, code: str, excerpts: Excerpts, deadline: Deadline
) -> None:
    known = {(o.kind, o.line) for o in result.observations}
    names = NameFlow()
    try:
        find_names(code, names, deadline)
        for row, line in enumerate(in_time(code.split("\n"), deadline)):
            found = PythonAnalysis(result.path, "regex")
            _check_text(found, line, row, excerpts)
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
    root = _PARSER.parse(source, deadline).root_node
    result.had_errors = root.has_error
    walk = _Walk(result, source, excerpts, reads_documentation="__doc__" in code)
    try:
        walk.run(root, deadline)
    finally:
        _add_names(result, walk.names, excerpts, deadline)


class _Walk:
    """One pass over a syntax tree.

    It is iterative, because hostile code can nest far deeper than Python can recurse. An
    expression inside another one, such as the parentheses of ``(a or b).c``, gets a name of its
    own when it is met, so that no part of the tree is gone through again for every level around it.
    """

    def __init__(
        self, result: PythonAnalysis, source: bytes, excerpts: Excerpts, reads_documentation: bool
    ) -> None:
        self.result = result
        self.source = source
        self.excerpts = excerpts
        self.reads_documentation = reads_documentation
        self.names = NameFlow()
        self._how: dict[int, Use] = {}  # by node: how the walk found out it is used
        self._named: set[str] = set()  # expressions that have a name of their own

    def run(self, root: Node, deadline: Deadline) -> None:
        stack = [root]
        visited = 0
        while stack:
            node = stack.pop()
            visited += 1
            if visited % STEPS_PER_CHECK == 0:
                deadline.check()
            stack.extend(reversed(self._visit(node)))

    def _visit(self, node: Node) -> list[Node]:
        """Take note of the node, and return those inside it to visit next."""
        kind = node.type
        if kind == "identifier":
            self._use((self._name(node),), node)
            return []
        if kind == "attribute":
            chain, base = self._chain(node)
            self._use(chain, node)
            return [] if base is None else [base]
        if kind in ("string", "concatenated_string"):
            return self._string(node)
        if kind == "call":
            return self._call(node)
        if kind in _BINDINGS:
            target = node.child_by_field_name("name") or node.child_by_field_name("left")
            value = node.child_by_field_name("value") or node.child_by_field_name("right")
            self._bind(node, target, value)
            if kind not in _ASSIGNMENTS:
                return [c for c in node.named_children if c != target]
        if kind == "import_statement":
            self._import(node)
            return []
        if kind == "import_from_statement":
            self._import_from(node)
            return []
        if kind in _NAMES_ONLY:
            return []
        # The rest can hold any other code.
        if kind in _LOOPS:
            left, right = (node.child_by_field_name(name) for name in ("left", "right"))
            self._bind(node, left, right)
        elif kind == "comparison_operator":
            for operand in node.named_children:
                self._how[operand.id] = Use.BOUND  # comparing gives it to nobody
        elif kind == "expression_statement":
            only = node.named_children
            if len(only) == 1 and only[0].type == "string":
                return self._string(only[0], is_read=self.reads_documentation)
        elif kind in _DEFINITIONS:
            name = node.child_by_field_name("name")
            return [c for c in node.named_children if c != name]
        elif kind in _PARAMETERS:
            return [c for c in node.named_children if c.type != "identifier"]
        return node.named_children

    def _name(self, node: Node) -> str:
        return plain_name(node_text(self.source, node))

    def _use(self, chain: Chain, node: Node) -> None:
        self.names.use(chain, node.start_point.row, self._how.pop(node.id, Use.NAMED))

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
        return (self._name_of_expression(base), *reversed(parts)), base

    def _name_of_expression(self, node: Node) -> str:
        """A name for an expression that gives one of the values inside it, or ""."""
        if node.type not in _TRANSPARENT and node.type != "named_expression":
            return ""
        name = f"#{node.id}"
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
                self.names.bind(name, (self._name(node),))
                self._how.setdefault(node.id, Use.BOUND)
            elif kind == "attribute":
                parts = []
                while node.type == "attribute":
                    self._how.setdefault(node.id, Use.BOUND)
                    parts.append(self._name(node.child_by_field_name("attribute")))
                    node = node.child_by_field_name("object")
                if node.type == "identifier":
                    self.names.bind(name, (self._name(node), *reversed(parts)))
                    continue
                inner = f"#{node.id}"
                self.names.bind(name, (inner, *reversed(parts)))
                if inner not in self._named:
                    self._named.add(inner)
                    pending.append((inner, node))
            elif kind in _ASSIGNMENTS:
                # Its own visit gives this name to the value.
                self.names.bind(name, (f"={node.id}",))
            elif kind in _TRANSPARENT:
                pending += [(name, child) for child in node.named_children]

    def _bind(self, node: Node, target: Node | None, value: Node | None) -> None:
        """Let each name in ``target`` stand for whatever ``value`` can give."""
        if target is None or value is None:
            return
        given = f"={node.id}"
        self._flow(given, value)
        pending = [target]
        while pending:
            part = pending.pop()
            if part.type in ("identifier", "attribute"):
                name = part.child_by_field_name("attribute") or part
                self.names.bind(self._name(name), (given,))
                self._how[part.id] = Use.BOUND
            elif part.type == "subscript":
                pending.append(part.child_by_field_name("value"))
            else:
                pending += part.named_children

    def _call(self, node: Node) -> list[Node]:
        function = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        given = [] if arguments is None else arguments.named_children
        empty = all(argument.type == "comment" for argument in given)
        if function is not None:
            self._how[function.id] = Use.CALLED_EMPTY if empty else Use.CALLED
            if function.type == "identifier" and self._name(function) in _ASKING:
                for argument in given:
                    self._how[argument.id] = Use.BOUND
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

    def _import(self, node: Node) -> None:
        for child in node.named_children:
            module, alias = self._imported(child)
            if not module:
                continue
            row = child.start_point.row
            self.names.imports(module, row, alias)
            if alias is None:
                self.names.imports(module[:1], row, module[0])

    def _import_from(self, node: Node) -> None:
        source = node.child_by_field_name("module_name")
        module: Chain = self._dotted(source)
        if source is not None and source.type == "relative_import":
            folder = next((c for c in source.named_children if c.type == "dotted_name"), None)
            module = (RELATIVE, *self._dotted(folder))
        if not module:
            return
        for child in node.children_by_field_name("name"):
            name, alias = self._imported(child)
            if name:
                self.names.imports((*module, *name), child.start_point.row, alias or name[-1])
        if any(c.type == "wildcard_import" for c in node.named_children):
            self.names.imports_all(module, node.start_point.row)

    def _string(self, node: Node, is_read: bool = True) -> list[Node]:
        """Check the text of a string, unless nothing reads it, and return the code inside it."""
        strings = [node]
        if node.type == "concatenated_string":
            strings = [c for c in node.named_children if c.type == "string"]
        inside: list[Node] = []
        text: list[str] = []
        for string in strings:
            prefix = ""
            for part in string.named_children:
                if part.type == "string_start":
                    prefix = node_text(self.source, part).lower()
                    if "`" in prefix:
                        self.result.had_errors = True  # Python 2 runs what is in backticks
                elif part.type == "string_content":
                    written = node_text(self.source, part)
                    text.append(written if "r" in prefix else decode_escapes(written))
                elif part.type == "interpolation":
                    text.append(_UNKNOWN_PART)
                    inside.append(part)
        if is_read:
            _check_text(self.result, "".join(text), node.start_point.row, self.excerpts)
        return inside


def decode_escapes(text: str) -> str:
    """``text`` as written between quotes, with its escapes decoded."""
    return _ESCAPE_RE.sub(_unescape, text) if "\\" in text else text


def _unescape(match: re.Match[str]) -> str:
    body = match.group()[1:]
    if body[0] in _SIMPLE_ESCAPES:
        return _SIMPLE_ESCAPES[body[0]]
    try:
        if body[0] == "N":
            return unicodedata.lookup(body[2:-1])
        if body[0] in "xuU" and len(body) > 1:
            return chr(int(body[1:], 16))
        return chr(int(body, 8))
    except (KeyError, ValueError, OverflowError):
        return match.group()
