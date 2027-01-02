"""What the code of a JavaScript file does with names and values, in a form that can be followed.

``js_reach`` needs this to find out what runs when a file is loaded. It only needs the parts of a
file that run then, and most of a library is functions that nobody has called yet. So a file is
read part by part: a part is the file itself or one function, and the functions in it are not looked
into until something calls them.

A part becomes a list of steps, such as "this name can be that value" and "this is called". Their
order does not matter, and neither do conditions: what stands behind "if" can run. Nothing is worked
out either. Texts that are put together are kept as their parts, and a comparison has no value.

Statements are read from a list of what is left to read, and a deep expression is cut into steps
with names of their own, because code that nobody trusts can be nested deeper than Python can call.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field

from tree_sitter import Node

from ..deadline import Deadline
from .js_nodes import (
    CLASSES,
    DECLARATIONS,
    FIELDS,
    FUNCTIONS,
    MEMBERS,
    NAME_TYPES,
    TYPED,
    key_text,
    last_operand,
    literal_value,
    name_of,
    operands_of,
    parameters_of,
    string_value,
    unescape,
)
from .syntax_tree import STEPS_PER_CHECK, node_text

_MAX_NESTED = 40  # expressions in an expression, before the inner one becomes a step of its own
_MAX_TEXTS = 100  # kept of one list or object: longer ones are tables of data
_MAX_PARTS = 50  # of a text that is put together
_MAX_CODE_CHARS = 100_000  # of a text, which can be code

# A name in one of these is not the same one outside of it.
_BLOCKS = frozenset(
    {"statement_block", "for_statement", "for_in_statement", "switch_body", "catch_clause"}
)
_FUNCTION_VALUES = FUNCTIONS - DECLARATIONS
# Holds the objects of each "with (x) {}" around some code. A name there can be an attribute of one.
_WITH = " with"
_YIELDS = " yields"  # the list of what a generator gives
SENT = " sent"  # and there, what it gets from "next(x)"
_COMPARISONS = frozenset({"==", "===", "!=", "!==", "<", "<=", ">", ">=", "in", "instanceof"})
_ONE_OF = frozenset({"||", "??"})
_ASSIGNS_ONE_OF = frozenset({"||=", "??=", "&&="})
_GIVES_OPERAND = frozenset({"await_expression", "yield_expression"})
_IN_PARENTHESES = frozenset({"parenthesized_expression", "sequence_expression", "type_assertion"})
# What a compiler adds to a class of TypeScript for "constructor(private name)".
_KEEPS_PARAMETER = frozenset({"accessibility_modifier", "readonly", "override_modifier"})


class Block:
    """Where names are declared: a part, or a block inside of it."""

    __slots__ = ("_slots", "number", "outer", "part", "in_with")

    def __init__(self, part: Part, outer: Block | None, number: int) -> None:
        self.part = part
        self.outer = outer
        self.number = number
        self.in_with: bool = outer is not None and outer.in_with
        self._slots: dict[str, str] = {}

    def declare(self, name: str) -> None:
        # The names of a part are all kept in one place while it runs, so those of its blocks get a
        # number. No name has a space in it.
        self._slots[name] = f"{name} {self.number}" if self.number else name

    def find(self, name: str) -> tuple[int, str] | None:
        """How many parts further out a name is declared, and what it is kept under there."""
        block: Block | None = self
        outwards = 0
        while block is not None:
            if (slot := block._slots.get(name)) is not None:
                return outwards, slot
            if block.outer is not None and block.outer.part is not block.part:
                outwards += 1
            block = block.outer
        return None


# Expressions. What has no value that matters is None.


class Unknown:
    """A number or a text that only shows when the code runs."""

    __slots__ = ()


UNKNOWN = Unknown()


@dataclass(slots=True, eq=False)
class Name:
    text: str
    block: Block
    place: tuple[int, str] | None = None  # once it was looked up
    is_global: bool = False


@dataclass(slots=True, eq=False)
class Get:
    of: Value | None
    name: str | Value | None  # None if it is no name


@dataclass(slots=True, eq=False)
class Call:
    function: Value | None
    arguments: list[Value | None]
    at: int  # where it is in the file
    is_new: bool = False
    spread: int | None = None  # the first argument that can stand for any number of them
    is_by_name: bool = False  # "f()", and not "(0, f)()" or "x.f()"


@dataclass(slots=True, eq=False)
class Load:
    """``import`` of a module, or of one thing in it."""

    module: str
    name: str | None
    at: int  # where it is in the file


@dataclass(slots=True, eq=False)
class Make:
    """A function, which is a new one each time the code around it runs."""

    part: Part


@dataclass(slots=True, eq=False)
class MakeObject:
    fields: list[tuple[str | Value | None, Value, str]]  # the last is "get", "set" or ""
    others: list[Value]  # that it also has all fields of
    is_list: bool = False
    later: list[Value] = field(default_factory=list)  # lists that are somewhere in this one


@dataclass(slots=True, eq=False)
class MakeClass:
    base: Value | None
    constructor: Part | None
    fields: Part | None  # gives an object of the class its fields
    methods: list[tuple[str | Value | None, Part, str, bool]]  # and whether it is static
    size: int


@dataclass(slots=True, eq=False)
class OneOf:
    values: list[Value]


@dataclass(slots=True, eq=False)
class Sum:
    """A text that is put together from these."""

    parts: list[Value]
    at: int


@dataclass(slots=True, eq=False)
class Each:
    """One element of a list."""

    of: Value


@dataclass(slots=True, eq=False)
class Argument:
    number: int
    is_rest: bool = False


@dataclass(slots=True, eq=False)
class This:
    outwards: int  # parts, as in ``Block.find``


@dataclass(slots=True, eq=False)
class Super:
    outwards: int


@dataclass(slots=True, eq=False)
class Itself:
    """The function that runs, which can have a name that only it knows."""


# A plain text is itself.
Value = (
    str
    | Unknown
    | Name
    | Get
    | Call
    | Load
    | Make
    | MakeObject
    | MakeClass
    | OneOf
    | Sum
    | Each
    | Argument
    | This
    | Super
    | Itself
)


# Steps


@dataclass(slots=True, eq=False)
class Assign:
    to: Name | Get
    value: Value


@dataclass(slots=True, eq=False)
class Do:
    value: Value


@dataclass(slots=True, eq=False)
class Return:
    value: Value


Step = Assign | Do | Return


@dataclass(slots=True, eq=False)
class File:
    """The text that parts belong to."""

    source: bytes
    at: int | None = None  # for code in a text: where the file runs it
    depth: int = 0  # of texts in texts


@dataclass(slots=True, eq=False)
class Part:
    """What runs at one time: the top level of a file, or a function."""

    file: File
    nodes: tuple[Node, ...]
    block: Block = field(init=False)
    kind: str = "function"  # or "arrow", "fields", "file" and "main"
    steps: list[Step] | None = None  # once it was read
    inner: list[Part] = field(default_factory=list)  # the parts right inside of it
    outer: Part | None = None

    @property
    def size(self) -> int:
        return sum(node.end_byte - node.start_byte for node in self.nodes)

    def read(self, deadline: Deadline) -> list[Step]:
        if self.steps is None:
            self.steps = []
            _Reader(self, deadline).read()
        return self.steps


def whole_file(source: bytes, root: Node, at: int | None = None) -> Part:
    part = Part(File(source, at), (root,), kind="file")
    part.block = Block(part, None, 0)
    for name in ("module", "exports", "require"):
        part.block.declare(name)
    return part


class _Reader:
    """Turns one part into steps."""

    def __init__(self, part: Part, deadline: Deadline) -> None:
        self._part = part
        self._source = part.file.source
        self._deadline = deadline
        self._steps = part.steps
        self._is_generator = False
        self._todo: list[tuple[Node, Block, Name | None]] = []
        self._blocks = 0
        self._names = 0
        self._spaces: dict[Block, Name] = {}  # the namespaces of TypeScript

    def read(self) -> None:
        part = self._part
        if part.kind == "fields":
            self._read_fields()
        elif part.kind == "file":
            self._read_file(operands_of(part.nodes[0]))
        else:
            self._read_function(part.nodes[0])
        seen = 0
        while self._todo:
            seen += 1
            if seen % STEPS_PER_CHECK == 0:
                self._deadline.check()
            node, block, name = self._todo.pop()
            if name is None:
                self._visit(node, block)
            elif (value := self._value(node, block, 0)) is not None:
                self._steps.append(Assign(name, value))

    def _later(self, nodes: list[Node], block: Block) -> None:
        self._todo += [(node, block, None) for node in reversed(nodes)]

    def _inside(self, block: Block) -> Block:
        self._blocks += 1
        return Block(self._part, block, self._blocks)

    def _new_name(self) -> Name:
        """For a value that has no name in the code."""
        self._names += 1
        name = Name(f" {self._names}", self._part.block)  # no name in the code has a space
        self._part.block.declare(name.text)
        return name

    def _named(self, value: Value) -> Value:
        """The same value, so that it can be used more than once and is only worked out once."""
        if isinstance(value, str | Unknown | Name | This | Argument):
            return value
        name = self._new_name()
        self._steps.append(Assign(name, value))
        return name

    # Parts

    def _new_part(self, kind: str, *nodes: Node, block: Block) -> Part:
        part = Part(self._part.file, nodes, kind=kind, outer=self._part)
        part.block = Block(part, block, 0)
        self._part.inner.append(part)
        return part

    def _function(self, node: Node, block: Block) -> Part:
        kind = "arrow" if node.type == "arrow_function" else "function"
        return self._new_part(kind, node, block=block)

    def _read_file(self, statements: list[Node]) -> None:
        block = self._part.block
        last = statements[-1] if statements else None
        if self._part.file.at is not None and last is not None and last.type == _STATEMENT:
            del statements[-1]  # eval("x") gives x
            if (value := self._value(next(iter(operands_of(last)), None), block, 0)) is not None:
                self._steps.append(Return(value))
        self._later(statements, block)

    def _read_function(self, node: Node) -> None:
        block = self._part.block
        name = node.child_by_field_name("name")
        if name is not None and node.type in ("function_expression", "generator_function"):
            block.declare(text := name_of(self._source, name))
            self._steps.append(Assign(Name(text, block), Itself()))
        if self._part.kind != "arrow":
            block.declare("arguments")
            self._steps.append(Assign(Name("arguments", block), Argument(0, is_rest=True)))
        if any(child.type == "*" for child in node.children):
            self._is_generator = True
            block.declare(_YIELDS)
            self._steps += [
                Assign(Name(_YIELDS, block), MakeObject([], [], True)),
                Return(Name(_YIELDS, block)),
            ]
        given = node.child_by_field_name("parameters")
        whole = operands_of(given) if given is not None else []
        whole = [part for part in whole if part.type != "decorator"]
        for number, pattern in enumerate(parameters_of(node)):
            around = whole[number] if number < len(whole) else pattern
            self._read_parameter(pattern, around, number, block)
        body = node.child_by_field_name("body")
        if body is None:
            return
        if body.type == "statement_block":
            self._later(operands_of(body), block)
        elif (value := self._value(body, block, 0)) is not None:
            self._steps.append(Return(value))

    def _read_parameter(self, pattern: Node, around: Node, number: int, block: Block) -> None:
        if pattern.type == "this":
            return
        value: Value = Argument(number)
        if pattern.type == "rest_pattern":
            value = Argument(number, is_rest=True)
            pattern = next(iter(operands_of(pattern)), pattern)
        default = around.child_by_field_name("value")
        if default is not None and (other := self._value(default, block, 0)) is not None:
            value = OneOf([value, other])
        self._declare(pattern, block)
        self._give(pattern, value, block)
        if pattern.type == "identifier" and any(
            child.type in _KEEPS_PARAMETER for child in around.children
        ):
            name = name_of(self._source, pattern)
            self._steps.append(Assign(Get(This(0), name), Name(name, block)))

    def _read_fields(self) -> None:
        for node in self._part.nodes:
            value = self._value(node.child_by_field_name("value"), self._part.block, 0)
            if value is not None:
                key = node.child_by_field_name("property") or node.child_by_field_name("name")
                name = self._key(key, self._part.block)
                self._steps.append(Assign(Get(This(0), name), value))

    # Statements, and expressions of which the value does not matter

    def _visit(self, node: Node, block: Block) -> None:
        kind = node.type
        if not node.child_count or kind in ("comment", "string"):
            return
        if visit := _VISITS.get(kind):
            visit(self, node, block)
            return
        if kind in _HAVE_EFFECTS:
            if (value := self._value(node, block, 0)) is not None:
                self._steps.append(Do(value))
            return
        if kind in _BLOCKS:
            block = self._inside(block)
        self._later(operands_of(node), block)

    def _visit_function(self, node: Node, block: Block) -> None:
        name = node.child_by_field_name("name")
        part = self._function(node, block)
        if node.type in DECLARATIONS and name is not None:
            # In a script, a function in a block is also there outside of it.
            self._part.block.declare(text := name_of(self._source, name))
            self._steps.append(Assign(Name(text, self._part.block), Make(part)))
            self._export(block, text)

    def _visit_class(self, node: Node, block: Block) -> None:
        name = node.child_by_field_name("name")
        value = self._class(node, block)
        if node.type != "class" and name is not None:
            block.declare(text := name_of(self._source, name))
            self._steps.append(Assign(Name(text, block), value))
            self._export(block, text)
        else:
            self._steps.append(Do(value))

    def _visit_declaration(self, node: Node, block: Block) -> None:
        where = self._part.block if node.type == "variable_declaration" else block
        for declared in operands_of(node):
            pattern = declared.child_by_field_name("name")
            if declared.type != "variable_declarator" or pattern is None:
                self._later([declared], block)
                continue
            self._declare(pattern, where)
            value = self._value(declared.child_by_field_name("value"), block, 0)
            self._give(pattern, value, block)
            for name in self._names_in(pattern):
                self._export(block, name)

    def _visit_loop(self, node: Node, block: Block) -> None:
        """``for (const x of list)``"""
        block = self._inside(block)
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        kind = node.child_by_field_name("kind")
        if kind is not None:
            self._declare(left, self._part.block if kind.type == "var" else block)
        value = self._value(right, block, 0)
        operator = node.child_by_field_name("operator")
        if value is not None and operator is not None and operator.type == "of":
            self._give(left, Each(value), block)
        self._later([part for part in (node.child_by_field_name("body"),) if part], block)

    def _visit_catch(self, node: Node, block: Block) -> None:
        block = self._inside(block)
        self._declare(node.child_by_field_name("parameter"), block)
        self._later([part for part in (node.child_by_field_name("body"),) if part], block)

    def _visit_with(self, node: Node, block: Block) -> None:
        of = self._value(node.child_by_field_name("object"), block, 0)
        block = self._inside(block)
        if of is not None:
            if not block.in_with:
                block.in_with = True
                self._part.block.declare(_WITH)
            self._steps.append(Assign(Name(_WITH, block), of))
        self._later([part for part in (node.child_by_field_name("body"),) if part], block)

    def _visit_if(self, node: Node, block: Block) -> None:
        condition = node.child_by_field_name("condition")
        then = node.child_by_field_name("consequence")
        parts = [condition, then, node.child_by_field_name("alternative")]
        if _asks_for_main(self._source, condition):
            self._new_part("main", then, block=block)
            parts.remove(then)
        self._later([part for part in parts if part is not None], block)

    def _visit_return(self, node: Node, block: Block) -> None:
        for given in operands_of(node)[:1]:
            if (value := self._value(given, block, 0)) is not None:
                if self._is_generator:  # the last "next()" gives it
                    value = self._named(value)
                    yields = Name(_YIELDS, self._part.block)
                    self._steps.append(Assign(Get(yields, UNKNOWN), value))
                self._steps.append(Return(value))

    def _visit_assignment(self, node: Node, block: Block) -> None:
        value = self._value(node.child_by_field_name("right"), block, 0)
        left = node.child_by_field_name("left")
        if node.type == "augmented_assignment_expression":
            operator = node.child_by_field_name("operator")
            if operator is None or operator.type not in _ASSIGNS_ONE_OF:
                value = UNKNOWN
        self._give(left, value, block)

    def _visit_update(self, node: Node, block: Block) -> None:
        """``i++``"""
        self._give(node.child_by_field_name("argument"), UNKNOWN, block)

    def _visit_import(self, node: Node, block: Block) -> None:
        if any(child.type == "type" for child in node.children[:2]):
            return
        source = node.child_by_field_name("source")
        for clause in operands_of(node):
            if clause.type == "import_require_clause":  # import x = require("x")
                source = clause.child_by_field_name("source")
                for part in operands_of(clause)[:1]:
                    self._import(part, source, None, block)
            for part in operands_of(clause) if clause.type == "import_clause" else ():
                if part.type == "identifier":
                    self._import(part, source, "default", block)
                elif part.type == "namespace_import":
                    for name in operands_of(part)[:1]:
                        self._import(name, source, None, block)
                for taken in operands_of(part) if part.type == "named_imports" else ():
                    name = taken.child_by_field_name("name")
                    alias = taken.child_by_field_name("alias") or name
                    self._import(alias, source, key_text(self._source, name) or "default", block)
        if (module := string_value(self._source, source)) is not None:
            self._steps.append(Do(Load(module, None, node.start_byte)))

    def _import(self, to: Node | None, source: Node | None, name: str | None, block: Block) -> None:
        module = string_value(self._source, source)
        if to is not None and to.type == "identifier" and module is not None:
            block.declare(text := name_of(self._source, to))
            self._steps.append(Assign(Name(text, block), Load(module, name, source.start_byte)))

    def _visit_alias(self, node: Node, block: Block) -> None:
        """``import x = A.b``"""
        name, *given = operands_of(node)
        if name.type == "identifier" and given:
            block.declare(text := name_of(self._source, name))
            if (value := self._value(given[0], block, 0)) is not None:
                self._steps.append(Assign(Name(text, block), value))

    def _visit_export(self, node: Node, block: Block) -> None:
        """What other files get does not matter here, only what the statement does itself."""
        value = node.child_by_field_name("value") or node.child_by_field_name("declaration")
        if value is not None:
            self._later([value], block)
        elif node.child_by_field_name("source") is None:  # export = x
            self._later([c for c in operands_of(node) if c.type != "export_clause"], block)
        elif (module := string_value(self._source, node.child_by_field_name("source"))) is not None:
            self._steps.append(Do(Load(module, None, node.start_byte)))

    def _visit_namespace(self, node: Node, block: Block) -> None:
        """``namespace N { export function f() {} }`` makes an object with what it exports."""
        name, body = node.child_by_field_name("name"), node.child_by_field_name("body")
        if body is None:
            return
        inner = self._inside(block)
        if name is not None and name.type == "identifier":
            block.declare(text := name_of(self._source, name))
            self._steps.append(Assign(Name(text, block), MakeObject([], [])))
            self._spaces[inner] = Name(text, block)
        self._later(operands_of(body), inner)

    # What is given to what

    def _declare(self, pattern: Node | None, block: Block) -> None:
        for name in self._names_in(pattern):
            block.declare(name)

    def _names_in(self, pattern: Node | None) -> Iterator[str]:
        pending = [pattern] if pattern is not None else []
        while pending:
            part = pending.pop()
            if part.type in NAME_TYPES:
                yield name_of(self._source, part)
            elif part.type == "pair_pattern":
                pending += [c for c in (part.child_by_field_name("value"),) if c is not None]
            elif part.type in ("assignment_pattern", "object_assignment_pattern"):
                pending += [c for c in (part.child_by_field_name("left"),) if c is not None]
            elif part.type in ("object_pattern", "array_pattern", "rest_pattern"):
                pending += operands_of(part)

    def _give(self, to: Node | None, value: Value | None, block: Block) -> None:
        """``to`` can be a name, an attribute or a pattern with many of them."""
        pending = [(to, value)]
        while pending:
            to, value = pending.pop()
            to = _plain(to)
            if to is None:
                continue
            kind = to.type
            if kind in NAME_TYPES:
                if value is not None:
                    self._steps.append(Assign(Name(name_of(self._source, to), block), value))
            elif kind in ("member_expression", "subscript_expression"):
                # Also without a value that matters, as a function can be called for it.
                place = self._attribute(to, block, 0)
                self._steps.append(Assign(place, UNKNOWN if value is None else value))
            elif kind in ("assignment_pattern", "object_assignment_pattern"):
                other = self._value(to.child_by_field_name("right"), block, 0)
                given = [each for each in (value, other) if each is not None]
                both = OneOf(given) if len(given) > 1 else next(iter(given), None)
                pending.append((to.child_by_field_name("left"), both))
            elif kind in ("object_pattern", "array_pattern"):
                whole = self._named(value) if value is not None else None
                pending += self._taken(to, whole, block)

    def _taken(
        self, pattern: Node, whole: Value | None, block: Block
    ) -> Iterator[tuple[Node | None, Value | None]]:
        """The parts of a pattern, and what each gets of the whole."""
        is_list = pattern.type == "array_pattern"
        for number, part in _places(pattern) if is_list else enumerate(operands_of(pattern)):
            to, name = part, None
            if part.type == "rest_pattern":
                rest = MakeObject([], [], True, [whole]) if is_list and whole else whole
                yield next(iter(operands_of(part)), None), rest
                continue
            if is_list:
                name = str(number)
            elif part.type == "pair_pattern":
                name = self._key(part.child_by_field_name("key"), block)
                to = part.child_by_field_name("value")
            elif part.type == "object_assignment_pattern":
                name = key_text(self._source, part.child_by_field_name("left"))
            else:
                name = key_text(self._source, part)
            yield to, Get(whole, name) if whole is not None else None

    def _export(self, block: Block, name: str) -> None:
        if (space := self._spaces.get(block)) is not None:
            self._steps.append(Assign(Get(space, name), Name(name, block)))

    # Expressions

    def _value(self, node: Node | None, block: Block, depth: int) -> Value | None:
        """What an expression can be. What it does besides becomes steps."""
        while node is not None:
            if node.type in TYPED:
                node = next(iter(operands_of(node)), None)
            elif node.type in _IN_PARENTHESES:
                *others, node = operands_of(node) or (None,)
                self._later([other for other in others if other is not None], block)
            else:
                break
        if node is None:
            return None
        kind = node.type
        if (give := _VALUES.get(kind)) is None:
            if node.child_count:
                self._todo.append((node, block, None))
            return None
        if depth > _MAX_NESTED and node.child_count:
            name = self._new_name()
            self._todo.append((node, block, name))
            return name
        return give(self, node, block, depth + 1)

    def _value_of_name(self, node: Node, block: Block, _: int) -> Value:
        name = name_of(self._source, node)
        if not block.in_with:
            return Name(name, block)
        return OneOf([Name(name, block), Get(Name(_WITH, block), name)])

    def _value_of_this(self, node: Node, block: Block, _: int) -> Value:
        """An arrow function has the "this" of the code around it."""
        part, outwards = self._part, 0
        while part.kind in ("arrow", "main") and part.outer is not None:
            part, outwards = part.outer, outwards + 1
        return Super(outwards) if node.type == "super" else This(outwards)

    def _value_of_text(self, node: Node, block: Block, depth: int) -> Value | None:
        if node.type == "number":
            return node_text(self._source, node)
        if node.end_byte - node.start_byte > _MAX_CODE_CHARS:
            return UNKNOWN
        text = literal_value(self._source, node)
        return self._sum(operands_of(node), block, depth) if text is None else text

    def _sum(self, parts: list[Node], block: Block, depth: int) -> Value:
        """``a + b`` and ``${a}${b}``"""
        found: list[Value] = []
        for part in parts:
            value: Value | None
            if part.type in ("string_fragment", "escape_sequence"):
                value = node_text(self._source, part)
                value = value if part.type == "string_fragment" else unescape(value)
            else:
                if part.type == "template_substitution":
                    part = next(iter(operands_of(part)), None)
                value = self._value(part, block, depth)
            if isinstance(value, str) and found and isinstance(found[-1], str):
                found[-1] += value
            else:
                found.append(UNKNOWN if value is None else value)
        if all(part.type == "number" for part in parts):
            return UNKNOWN
        return (
            found[0]
            if len(found) == 1 and isinstance(found[0], str)
            else Sum(found, parts[0].start_byte)
        )

    def _operands_of_sum(self, node: Node) -> list[Node]:
        """Of ``a + b + c``, however long it is."""
        found: list[Node] = []
        pending = [node]
        while pending:
            part = _plain(pending.pop())
            if part is None:
                continue
            operator = part.child_by_field_name("operator") if _is_operation(part) else None
            if operator is not None and operator.type == "+":
                pending += [part.child_by_field_name("right"), part.child_by_field_name("left")]
            else:
                found.append(part)
        return found

    def _attribute(self, node: Node, block: Block, depth: int) -> Get:
        of = self._value(last_operand(node.child_by_field_name("object")), block, depth)
        if node.type != "subscript_expression":
            return Get(of, name_of(self._source, node.child_by_field_name("property")))
        return Get(of, self._value(node.child_by_field_name("index"), block, depth))

    def _value_of_call(self, node: Node, block: Block, depth: int) -> Value:
        is_new = node.type == "new_expression"
        function = node.child_by_field_name("constructor" if is_new else "function")
        given = node.child_by_field_name("arguments")
        parts = operands_of(given) if given is not None else []
        if given is not None and given.type == "template_string":  # name`text ${x}`
            parts = [part for part in parts if part.type == "template_substitution"]
            parts = [None, *(next(iter(operands_of(part)), None) for part in parts)]
        arguments: list[Value | None] = []
        spread = None
        for number, part in enumerate(parts):
            if part is not None and part.type == "spread_element":
                spread = number if spread is None else spread
                of = self._value(next(iter(operands_of(part)), None), block, depth)
                arguments.append(Each(of) if of is not None else None)
            else:
                arguments.append(self._value(part, block, depth))
        called = last_operand(function)
        if called is not None and called.type == "import":
            value: Value | None = Name("require", self._part.block, is_global=True)
        else:
            value = self._value(called, block, depth)
        by_name = called is not None and called.type == "identifier"
        return Call(value, arguments, node.start_byte, is_new, spread, by_name)

    def _value_of_function(self, node: Node, block: Block, _: int) -> Value:
        return Make(self._function(node, block))

    def _key(self, key: Node | None, block: Block) -> str | Value | None:
        if key is None:
            return None
        if key.type == "computed_property_name":
            return self._value(next(iter(operands_of(key)), None), block, 0)
        if key.type in ("private_property_identifier", "number"):
            return node_text(self._source, key)
        return key_text(self._source, key)

    def _value_of_object(self, node: Node, block: Block, depth: int) -> Value:
        fields: list[tuple[str | Value | None, Value, str]] = []
        others: list[Value] = []
        later: list[Value] = []
        is_list, is_moved = node.type == "array", False
        texts = 0
        for number, part in _places(node) if is_list else enumerate(operands_of(node)):
            value: Value | None
            name: str | Value | None = None if is_moved else str(number)
            how = ""
            if part.type == "spread_element":
                if value := self._value(next(iter(operands_of(part)), None), block, depth):
                    (later if is_list and number else others).append(value)
                is_moved = is_list
                continue
            if part.type == "pair":
                name = self._key(part.child_by_field_name("key"), block)
                value = self._value(part.child_by_field_name("value"), block, depth)
            elif part.type == "method_definition":
                name = self._key(part.child_by_field_name("name"), block)
                how = _accessor(part) or "method"
                value = Make(self._function(part, block))
            elif part.type == "shorthand_property_identifier":
                value = Name(name := name_of(self._source, part), block)
            else:
                value = self._value(part, block, depth)
            if isinstance(value, str):
                texts += 1
                if texts > _MAX_TEXTS:
                    continue
            if value is not None:
                fields.append((name, value, how))
        if texts > _MAX_TEXTS:
            fields.append((None if is_list else UNKNOWN, UNKNOWN, ""))
        return MakeObject(fields, others, is_list, later)

    def _value_of_class(self, node: Node, block: Block, _: int) -> Value:
        return self._class(node, block)

    def _class(self, node: Node, block: Block) -> Value:
        """What is static in a class runs at once, and its fields each time one is made of it."""
        block = self._inside(block)
        if (name := node.child_by_field_name("name")) is not None:
            block.declare(name_of(self._source, name))
        base = None
        for clause in (c for c in node.children if c.type == "class_heritage"):
            for part in operands_of(clause):
                if part.type == "extends_clause":
                    part = part.child_by_field_name("value")
                elif part.type == "implements_clause":
                    continue
                base = self._value(part, block, 0) if base is None else base
        body = node.child_by_field_name("body")
        members = operands_of(body) if body is not None else []
        fields = [part for part in members if part.type in FIELDS and not _is_static(part)]
        made = MakeClass(base, None, None, [], node.end_byte - node.start_byte)
        if fields:
            made.fields = self._new_part("fields", *fields, block=block)
        itself = self._named(made)
        for part in members:
            if part.type == "method_definition":
                function = self._function(part, block)
                key = self._key(part.child_by_field_name("name"), block)
                if key == "constructor" and not _is_static(part):
                    made.constructor = function
                else:
                    made.methods.append((key, function, _accessor(part), _is_static(part)))
            elif part.type == "class_static_block":
                self._later(operands_of(part), block)
            elif part.type in FIELDS and _is_static(part):
                key = part.child_by_field_name("property") or part.child_by_field_name("name")
                value = self._value(part.child_by_field_name("value"), block, 0)
                if value is not None:
                    self._steps.append(Assign(Get(itself, self._key(key, block)), value))
            self._decorate(part, Get(itself, "prototype"), block)
        self._decorate(node, itself, block)
        if name is not None:
            self._steps.append(Assign(Name(name_of(self._source, name), block), itself))
        return itself

    def _decorate(self, node: Node, what: Value, block: Block) -> None:
        """``@name`` in front of a class or a part of one calls a function with it."""
        for decorator in node.children if node.type != "decorator" else (node,):
            if decorator.type == "decorator":
                value = self._value(next(iter(operands_of(decorator)), None), block, 0)
                self._steps.append(Do(Call(value, [what], decorator.start_byte)))

    def _value_of_assignment(self, node: Node, block: Block, depth: int) -> Value | None:
        value = self._value(node.child_by_field_name("right"), block, depth)
        operator = node.child_by_field_name("operator")
        left = node.child_by_field_name("left")
        if operator is not None and operator.type not in _ASSIGNS_ONE_OF:  # "a += b"
            self._give(left, UNKNOWN, block)
            return UNKNOWN
        if value is not None:
            value = self._named(value)
        self._give(left, value, block)
        if operator is None:
            return value
        before = self._value(left, block, depth)
        return _one_of([each for each in (before, value) if each is not None])

    def _value_of_choice(self, node: Node, block: Block, depth: int) -> Value | None:
        """``a ? b : c``, ``a || b`` and ``a && b``, as long as the chain is."""
        found: list[Value] = []
        pending = [node]
        while pending:
            part = pending.pop()
            if part.type == "ternary_expression":
                self._later([part.child_by_field_name("condition")], block)
                names = ("alternative", "consequence")
                pending += [c for c in map(part.child_by_field_name, names) if c is not None]
                continue
            operator = part.child_by_field_name("operator") if _is_operation(part) else None
            if operator is not None and operator.type in (*_ONE_OF, "&&"):
                left, right = part.child_by_field_name("left"), part.child_by_field_name("right")
                if operator.type in _ONE_OF:
                    pending += [right, left]
                else:
                    self._later([left], block)
                    pending.append(right)
            elif operator is not None:
                is_sum = operator.type == "+"
                parts = self._operands_of_sum(part) if is_sum else operands_of(part)
                if is_sum and sum(part.type != "string" for part in parts) <= _MAX_PARTS:
                    found.append(self._sum(parts, block, depth))
                    continue
                self._later(parts, block)
                if operator.type not in _COMPARISONS:
                    found.append(UNKNOWN)
            elif (value := self._value(part, block, depth)) is not None:
                found.append(value)
        return _one_of(found)

    def _value_of_update(self, node: Node, block: Block, _: int) -> Value:
        self._visit_update(node, block)
        return UNKNOWN

    def _value_of_import_meta(self, node: Node, block: Block, _: int) -> Value:
        return Name("".join(node_text(self._source, node).split()), block, is_global=True)

    def _value_of_operand(self, node: Node, block: Block, depth: int) -> Value | None:
        """``await x`` and ``yield x`` are taken for x, and so is what a promise of x gives."""
        value = self._value(next(iter(operands_of(node)), None), block, depth)
        if node.type != "yield_expression":
            return value
        given = Name(_YIELDS, self._part.block)
        sent = Get(given, SENT)
        if value is None:
            return sent
        value = self._named(value)
        is_for_all = any(child.type == "*" for child in node.children)  # of another generator
        self._steps.append(Assign(Get(given, UNKNOWN), Each(value) if is_for_all else value))
        return OneOf([value, sent])


def _one_of(values: list[Value]) -> Value | None:
    return OneOf(values) if len(values) > 1 else next(iter(values), None)


def _is_operation(node: Node) -> bool:
    return node.type == "binary_expression"


def _plain(node: Node | None) -> Node | None:
    """``node`` without parentheses and types."""
    while node is not None and (node.type in TYPED or node.type == "parenthesized_expression"):
        node = next(iter(operands_of(node)), None)
    return node


def _is_static(member: Node) -> bool:
    return any(child.type == "static" for child in member.children)


def _places(items: Node) -> Iterator[tuple[int, Node]]:
    """What is in a list or its pattern, each with its place: some can be empty, as in "[, x]"."""
    place = 0
    for child in items.children:
        if child.type == ",":
            place += 1
        elif child.is_named and child.type != "comment":
            yield place, child


def _accessor(method: Node) -> str:
    return next((child.type for child in method.children if child.type in ("get", "set")), "")


def _asks_for_main(source: bytes, condition: Node | None) -> bool:
    """Whether code only runs if the file is started as a program, and not when it is loaded.

    ``require.main === module``, ``!module.parent``, ``import.meta.main``, and a comparison of
    ``import.meta.url`` or ``__filename`` with ``process.argv``. Nothing else may be in it: with
    "||" and another condition, the code can run in other cases as well.
    """
    condition = _plain(condition)
    if condition is None:
        return False
    text = "".join(node_text(source, condition).split())
    if condition.type != "binary_expression":
        return text in ("!module.parent", "import.meta.main")
    operator = condition.child_by_field_name("operator").type
    if operator not in ("==", "==="):
        return False
    sides = [
        "".join(node_text(source, condition.child_by_field_name(side)).split())
        for side in ("left", "right")
    ]
    if sorted(sides) == ["module", "require.main"]:
        return True
    return any("process.argv" in side for side in sides) and any(
        "import.meta.url" in side or "__filename" in side for side in sides
    )


_STATEMENT = "expression_statement"
_Visit = Callable[[_Reader, Node, Block], None]
_VISITS: Mapping[str, _Visit] = {
    **dict.fromkeys(FUNCTIONS, _Reader._visit_function),
    **dict.fromkeys(CLASSES, _Reader._visit_class),
    **dict.fromkeys(("variable_declaration", "lexical_declaration"), _Reader._visit_declaration),
    "for_in_statement": _Reader._visit_loop,
    "catch_clause": _Reader._visit_catch,
    "if_statement": _Reader._visit_if,
    "with_statement": _Reader._visit_with,
    "return_statement": _Reader._visit_return,
    **dict.fromkeys(
        ("assignment_expression", "augmented_assignment_expression"), _Reader._visit_assignment
    ),
    "update_expression": _Reader._visit_update,
    "import_statement": _Reader._visit_import,
    "import_alias": _Reader._visit_alias,
    "export_statement": _Reader._visit_export,
    **dict.fromkeys(("internal_module", "module"), _Reader._visit_namespace),
}
_Give = Callable[[_Reader, Node, Block, int], Value | None]
_VALUES: Mapping[str, _Give] = {
    **dict.fromkeys(NAME_TYPES, _Reader._value_of_name),
    **dict.fromkeys(("this", "super"), _Reader._value_of_this),
    **dict.fromkeys(("string", "template_string", "number"), _Reader._value_of_text),
    **dict.fromkeys(MEMBERS, _Reader._attribute),
    **dict.fromkeys(("call_expression", "new_expression"), _Reader._value_of_call),
    **dict.fromkeys(_FUNCTION_VALUES, _Reader._value_of_function),
    **dict.fromkeys(("object", "array"), _Reader._value_of_object),
    "class": _Reader._value_of_class,
    **dict.fromkeys(
        ("assignment_expression", "augmented_assignment_expression"), _Reader._value_of_assignment
    ),
    **dict.fromkeys(("ternary_expression", "binary_expression"), _Reader._value_of_choice),
    **dict.fromkeys(_GIVES_OPERAND, _Reader._value_of_operand),
    "update_expression": _Reader._value_of_update,
    "meta_property": _Reader._value_of_import_meta,
}
# Of these, a statement only needs what they do. To look at an attribute can call a function, and so
# can an object by itself.
_HAVE_EFFECTS = frozenset(
    {"call_expression", "new_expression", "object", *MEMBERS, *_GIVES_OPERAND}
)
