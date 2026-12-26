"""Work out what strings a Python expression can give, without running anything.

``"sys" + "tem"``, ``"metsys"[::-1]`` and ``b64decode("c3lzdGVt").decode()`` all give "system". A
name or a piece of code written that way is there to be missed, so expressions made of constants
are worked out here, with a small set of operations of our own. Names are followed to the constants
that the file gives them.

The result says whether it is complete: a parameter, a file or an unknown function can give any
string. All work is limited, as a few characters of source can ask for a string of any size.
"""

from __future__ import annotations

import base64
import binascii
import bz2
import codecs
import lzma
import operator
import re
import textwrap
import unicodedata
import zlib
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from itertools import pairwise
from types import MappingProxyType

from tree_sitter import Node, Tree

from ..deadline import Deadline
from .py_names import STRING_MAKERS, TELLING_WORDS, plain_name
from .syntax_tree import node_text

Scalar = str | bytes | int

# The most characters one string may have, and all strings of a file together.
_MAX_CHARS = 2_000_000
_MAX_CHARS_PER_FILE = 16_000_000
_MAX_STEPS_PER_FILE = 2_000_000
_STEPS_PER_CHECK = 1000
# How many different strings one expression can give before the rest is left open.
_MAX_VALUES = 16
_MAX_DEPTH = 40
_MAX_INTEGER = 2**64
_MAX_ITEMS = 100_000
# What an item of a list counts for among the characters: it takes that much more memory.
_CHARS_PER_ITEM = 16
_MAX_WRITTEN_CHARS = 200

_ESCAPE_RE = re.compile(
    r"\\(?:\n|x[0-9A-Fa-f]{2}|[0-7]{1,3}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|N\{[^{}\n]{1,100}\}|.)",
    re.DOTALL,
)
_SIMPLE_ESCAPES = {
    **{"\n": "", "\\": "\\", "'": "'", '"': '"', "a": "\a", "b": "\b", "f": "\f"},
    **{"n": "\n", "r": "\r", "t": "\t", "v": "\v"},
}
_WORD_RE = re.compile(r"\w++")
_PERCENT_RE = re.compile(r"%(?:\((\w+)\))?([sdc%])|%")
_NOTHING: Mapping[str, Constant] = MappingProxyType({})
_BRACES_RE = re.compile(r"\{\{|\}\}|\{(\w*)\}|[{}]")
# In a string with an "f" in front, a brace is written twice. "\N{...}" has single ones.
_DOUBLED_RE = re.compile(r"(\\N\{[^{}\n]*\})|([{}])\2")
_INTEGER_RE = re.compile(r"(?:0[xob])?[0-9a-f_]{1,20}", re.IGNORECASE)


def decode_escapes(text: str, is_bytes: bool = False) -> str:
    """``text`` as written between quotes, with its escapes decoded."""
    if "\\" not in text:
        return text
    return _ESCAPE_RE.sub(_unescape_byte if is_bytes else _unescape, text)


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


def _unescape_byte(match: re.Match[str]) -> str:
    return match.group() if match.group()[1] in "NuU" else _unescape(match)


def telling_words(text: str) -> frozenset[str]:
    """The words in ``text`` that name something the analysis looks for."""
    return frozenset(w for w in map(str.lower, _WORD_RE.findall(text)) if w in TELLING_WORDS)


def _seen(words: frozenset[str], written: str) -> frozenset[str]:
    """Those of ``words`` that a reader sees in a literal, also as a part of a longer word."""
    if len(written) > _MAX_WRITTEN_CHARS:
        return words & telling_words(written)
    written = written.lower()
    return frozenset(word for word in words if word in written)


@dataclass(slots=True)
class PythonCode:
    """A piece of source and its tree: the file itself, or code that it holds in a string."""

    source: bytes
    tree: Tree
    row: int | None = None  # where the string is

    def text(self, node: Node | None) -> str:
        return node_text(self.source, node)

    def name(self, node: Node | None) -> str:
        return plain_name(node_text(self.source, node))

    def row_of(self, node: Node) -> int:
        return node.start_point[0] if self.row is None else self.row


@dataclass(frozen=True, slots=True)
class Constant:
    value: Scalar | tuple[Constant, ...]
    # The literals it was made from, as they are in the source.
    written: tuple[str, ...] = ()
    was_encoded: bool = False

    @property
    def text(self) -> str:
        if isinstance(self.value, bytes):
            return self.value.decode("utf-8", "replace")
        return self.value if isinstance(self.value, str) else ""

    def hidden_words(self) -> list[str]:
        """The telling words in it that a reader of the source does not see."""
        words = telling_words(self.text)
        for written in self.written if words else ():
            words -= _seen(words, written)
        return sorted(words)


@dataclass(frozen=True, slots=True)
class Folded:
    values: tuple[Constant, ...] = ()
    is_complete: bool = False  # it cannot give anything else

    @property
    def only(self) -> Constant | None:
        return self.values[0] if self.is_complete and len(self.values) == 1 else None


UNKNOWN = Folded()
# In place of the name of the file's own module, which only this file does not say.
_OWN_NAME = Constant(".", ("__name__",))


class _TooMuch(Exception):
    """An expression asks for more than the limits allow."""


@dataclass(frozen=True, slots=True)
class _Binding:
    code: PythonCode
    node: Node
    is_each: bool = False  # the name is given each item in turn


class StringFolder:
    """The strings in one file.

    ``functions`` says which known functions a node can stand for, and whether it can be nothing
    from another file.
    """

    def __init__(
        self,
        functions: Callable[[PythonCode, Node], tuple[set[str], bool]],
        deadline: Deadline,
    ) -> None:
        self.deadline = deadline
        self._functions = functions
        self._bindings: dict[str, list[_Binding]] = {}
        self._open: set[str] = set()  # names that something else than a constant can be bound to
        self._imported: set[str] = set()  # the same, but only by an import
        self.is_all_open = False
        self._is_changed = False  # the same, for names outside of code that is a string
        # By node and, for what is bound to it, by name.
        self._complete: dict[int | str, Folded] = {}
        self._partial: dict[int | str, Folded] = {}
        self._called: dict[int, tuple[set[str], bool]] = {}
        self._active: set[int] = set()
        self._chars = _MAX_CHARS_PER_FILE
        self._steps = _MAX_STEPS_PER_FILE

    # What the walk tells

    def bind(self, name: str, code: PythonCode, node: Node, is_each: bool = False) -> None:
        self._bindings.setdefault(name, []).append(_Binding(code, node, is_each))
        self._complete.clear()  # what was all a name could give is so no more
        self._called.clear()

    def leave_open(self, name: str, is_import: bool = False) -> None:
        names = self._imported if is_import else self._open
        if name not in names:
            names.add(name)
            self._complete.clear()
            self._called.clear()

    def is_bound(self, name: str) -> bool:
        return self._is_changed or name in self._bindings

    def bound_to(self, name: str) -> tuple[PythonCode, Node] | None:
        """The one expression that the name can stand for."""
        bindings = self._bindings.get(name, ())
        is_open = self._is_changed or name in self._open or name in self._imported
        if len(bindings) != 1 or is_open or bindings[0].is_each:
            return None
        return bindings[0].code, bindings[0].node

    def bound(self) -> Iterator[tuple[str, PythonCode, Node]]:
        """Every name with each expression it is given."""
        for name, bindings in self._bindings.items():
            for binding in bindings:
                yield name, binding.code, binding.node

    def leave_all_open(self, *, in_text: bool = False) -> None:
        """Any name can be given any string, as by ``globals().update(...)``. With ``in_text``, only
        those in code that is itself a string can, as it runs with variables of its own."""
        self._is_changed |= not in_text
        if self.is_all_open:
            return
        self.is_all_open = True
        self._complete.clear()
        self._called.clear()

    def start_round(self) -> None:
        """Forget what was not complete: more names may have become known."""
        self._partial.clear()
        self._called.clear()

    # Working out

    def fold(self, code: PythonCode, node: Node | None) -> Folded:
        """What the expression can give."""
        if node is None:
            return UNKNOWN
        try:
            return self._fold(code, node, 0, None)
        except _TooMuch:
            return UNKNOWN

    def start_of(self, code: PythonCode, node: Node | None) -> str:
        """The constant text with which every string that the expression gives starts."""
        if self._is_redefined("__radd__") or self._is_redefined("__rmod__"):
            return ""  # what is added to the text decides what comes out
        while node is not None:
            if node.type == "parenthesized_expression":
                node = _only_child(node)
            elif node.type == "binary_operator":
                if code.text(node.child_by_field_name("operator")) not in ("+", "%"):
                    return ""
                right, node = (node.child_by_field_name(side) for side in ("right", "left"))
                if not is_sum(code, node) and self.fold(code, node).only == _OWN_NAME:
                    return "." if self.start_of(code, right).startswith(".") else ""
            elif node.type == "call":
                function = node.child_by_field_name("function")
                if function.type != "attribute" or (
                    code.text(function.child_by_field_name("attribute")) != "format"
                ):
                    return ""
                node = function.child_by_field_name("object")
            elif node.type == "string" and any(c.type == "interpolation" for c in node.children):
                first = node.children[1]
                if first.type == "string_content":
                    return decode_escapes(_with_single_braces(code.text(first)))
                if len(first.children) != 3:  # {name:.0} leaves nothing of it
                    return ""
                node = first.child_by_field_name("expression")
                if self.fold(code, node).only == _OWN_NAME:
                    return "." if code.text(first.next_sibling).startswith(".") else ""
            else:
                constant = self.fold(code, node).only
                # In a template, up to the first place that is filled in.
                start = constant.text[:_MAX_WRITTEN_CHARS] if constant else ""
                return re.split(r"[%{]", start)[0]
        return ""

    def runs(self, code: PythonCode, node: Node) -> list[Constant]:
        """The constant pieces of a sum, each as long as possible."""
        runs: list[Constant] = []
        pieces: list[Constant] = []
        for operand in [*sum_operands(code, node), None]:
            constant = self.fold(code, operand).only
            if constant is not None and isinstance(constant.value, int | tuple):
                constant = None
            if constant and (not pieces or isinstance(constant.value, type(pieces[0].value))):
                pieces.append(constant)
                continue
            if len(pieces) > 1:
                with suppress(_TooMuch, LookupError):
                    runs.append(self._joined(pieces))
            pieces = []
        return runs

    def _spend(self, chars: int) -> None:
        self._chars -= chars
        if chars > _MAX_CHARS or self._chars < 0:
            raise _TooMuch

    def _items(self, constant: Constant) -> tuple[Constant, ...]:
        """What a loop over the value gives."""
        value = constant.value
        if isinstance(value, tuple):
            return value
        _refuse_own_name(constant)
        self._spend(len(value) * _CHARS_PER_ITEM)
        return tuple(Constant(item, was_encoded=constant.was_encoded) for item in value)

    def _fold(
        self, code: PythonCode, node: Node, depth: int, scope: Mapping[str, Constant] | None
    ) -> Folded:
        key = node.id
        if scope is None:
            known = self._complete.get(key) or self._partial.get(key)
            if known is not None:
                return known
            if key in self._active:
                return UNKNOWN
        self._steps -= 1
        if self._steps % _STEPS_PER_CHECK == 0:
            self.deadline.check()
        if depth > _MAX_DEPTH or self._steps < 0:
            return UNKNOWN
        self._active.add(key)
        try:
            result = self._work_out(code, node, depth + 1, scope)
        finally:
            self._active.discard(key)
        # An integer is quicker to read again than to keep, and a file can hold a million.
        if scope is None and node.type != "integer":
            (self._complete if result.is_complete else self._partial)[key] = result
        return result

    def _work_out(
        self, code: PythonCode, node: Node, depth: int, scope: Mapping[str, Constant] | None
    ) -> Folded:
        kind = node.type

        def fold(inner: Node | None) -> Folded:
            return UNKNOWN if inner is None else self._fold(code, inner, depth, scope)

        if kind == "string":
            return self._string(code, node, fold)
        if kind == "integer":
            return _one(_integer(code.text(node)))
        if kind == "identifier":
            name = code.name(node)
            if scope and name in scope:
                return Folded((scope[name],), True)
            return self._bound(name, depth)
        if kind == "parenthesized_expression":
            return fold(_only_child(node))
        if kind == "named_expression":
            return fold(node.child_by_field_name("value"))
        if kind == "assignment":  # the inner one of a = b = "x"
            return fold(node.child_by_field_name("right"))
        if kind == "attribute":
            name = code.name(node.child_by_field_name("attribute"))
            # Never complete: whatever the object is, another file can have set its attributes.
            return Folded(
                (*self._bound(f".{name}", depth).values, *self._bound(name, depth).values)
            )
        if kind in ("conditional_expression", "boolean_operator"):
            operands = operands_of(node)
            if kind == "conditional_expression":
                operands = operands[:1] + operands[2:]
            return _either([fold(operand) for operand in operands])
        if kind == "concatenated_string":
            return self._each([fold(c) for c in operands_of(node)], self._joined)
        if kind == "binary_operator":
            return self._operation(code, node, fold)
        if kind == "unary_operator":
            operand = fold(node.child_by_field_name("argument")).only
            if operand and isinstance(operand.value, int) and node.children[0].type == "-":
                return _one(-operand.value)
            return UNKNOWN
        if kind in ("list", "tuple", "expression_list"):  # a set has an order of its own
            items = []
            if node.named_child_count > _MAX_ITEMS:
                return UNKNOWN
            for child in operands_of(node):
                item = fold(child).only
                if item is None:
                    return UNKNOWN
                items.append(item)
            return _one(tuple(items))
        if kind == "subscript":
            return self._item(node, fold)
        if kind in ("generator_expression", "list_comprehension"):
            return self._comprehension(code, node, depth, scope)
        if kind == "call":
            return self._call(code, node, fold)
        return UNKNOWN

    def _bound(self, name: str, depth: int) -> Folded:
        known = self._complete.get(name) or self._partial.get(name)
        if known is None:
            known = self._work_out_name(name, depth)
            (self._complete if known.is_complete else self._partial)[name] = known
        return known

    def _work_out_name(self, name: str, depth: int) -> Folded:
        bindings = self._bindings.get(name)
        is_open = self.is_all_open or name in self._open or name in self._imported
        if not bindings:
            if name in ("__name__", "__package__"):
                return Folded((_OWN_NAME,), not is_open)
            return UNKNOWN
        found = []
        for binding in bindings[: _MAX_VALUES + 1]:
            result = self._fold(binding.code, binding.node, depth, None)
            if binding.is_each:
                sequence = result.only
                if sequence is None or not isinstance(sequence.value, tuple):
                    result = UNKNOWN
                else:
                    result = Folded(sequence.value, True)
            if any(self._can_change(binding, constant) for constant in result.values):
                result = Folded(result.values)
            found.append(result)
        if is_open or len(bindings) > _MAX_VALUES:
            found.append(UNKNOWN)
        return _either(found)

    def _can_change(self, binding: _Binding, constant: Constant) -> bool:
        """Whether the value can be a list, in which other strings may have been put since, or the
        syntax tree of a text, which can be changed as well."""
        node = binding.node
        if not isinstance(constant.value, tuple):
            function = node.child_by_field_name("function") if node.type == "call" else None
            return function is not None and "parse" in self._names_of(binding.code, function)[0]
        is_tuple = node.type in ("tuple", "expression_list") and not binding.is_each
        # What another name stands for has been judged there.
        return node.type != "identifier" and (
            not is_tuple or any(isinstance(item.value, tuple) for item in constant.value)
        )

    def _string(self, code: PythonCode, node: Node, fold: Callable) -> Folded:
        parts: list[Folded] = []
        prefix = ""
        for part in node.named_children:
            if part.type == "string_start":
                prefix = code.text(part).lower()
                if "`" in prefix:
                    return UNKNOWN
            elif part.type in ("string_content", "string_end"):
                written = code.text(part)
                if part.type == "string_end":
                    # The backslashes at the end of a raw string are taken for a part of it.
                    written = written.rstrip("'\"")
                    if not written:
                        continue
                self._spend(len(written))
                is_bytes = "b" in prefix
                is_raw = "r" in prefix
                source = _with_single_braces(written, is_raw) if "f" in prefix else written
                value: Scalar = source if is_raw else decode_escapes(source, is_bytes=is_bytes)
                if is_bytes:
                    value = value.encode("latin-1", "replace")
                parts.append(Folded((Constant(value, (written,)),), True))
            elif part.type == "interpolation":
                if len(part.children) != 3:  # {name!r}, {name:5} or {name=}
                    return UNKNOWN
                parts.append(self._each([fold(part.child_by_field_name("expression"))], _as_text))
        if not parts:
            return _one(b"" if "b" in prefix else "")
        return parts[0] if len(parts) == 1 else self._each(parts, self._joined)

    def _each(
        self, operands: Sequence[Folded], work: Callable[[list[Constant]], Constant]
    ) -> Folded:
        """``work`` done with every choice of values, as far as there are only a few."""
        choices: list[list[Constant]] = [[]]
        is_complete = True
        for operand in operands:
            if not operand.values:
                return UNKNOWN
            is_complete &= operand.is_complete
            if len(operand.values) == 1:
                for choice in choices:
                    choice.append(operand.values[0])
                continue
            if len(choices) * len(operand.values) > _MAX_VALUES:
                return UNKNOWN
            choices = [[*choice, value] for choice in choices for value in operand.values]
        values = []
        for choice in choices:
            try:
                values.append(work(choice))
            except (ValueError, TypeError, AttributeError, LookupError, OverflowError, EOFError):
                is_complete = False  # at run time this would be an error, or it is not known here
        return Folded(_distinct(values), is_complete and bool(values))

    def _joined(self, pieces: Sequence[Constant]) -> Constant:
        values = [p.value for p in pieces]
        # The name of the module itself can be the start or the end of a longer one: "o" + "s".
        for before, after in pairwise(p for p in pieces if p.value):
            if (before == _OWN_NAME and after.text[:1] not in (".", ":")) or after == _OWN_NAME:
                raise LookupError
        kind = type(values[0]) if values else str
        if kind not in (str, bytes) or not all(isinstance(v, kind) for v in values):
            raise TypeError
        self._spend(sum(map(len, values)))
        return Constant(
            kind().join(values),
            tuple(dict.fromkeys(w for p in pieces for w in p.written)),
            any(p.was_encoded for p in pieces),
        )

    def _operation(self, code: PythonCode, node: Node, fold: Callable) -> Folded:
        symbol = code.text(node.child_by_field_name("operator"))
        if symbol == "+":
            operands = [fold(operand) for operand in sum_operands(code, node)]
            return self._each(operands, self._sum)
        left, right = (fold(node.child_by_field_name(side)) for side in ("left", "right"))
        if symbol == "%" and left.values and not isinstance(left.values[0].value, int):
            given = node.child_by_field_name("right")
            while given is not None and given.type == "parenthesized_expression":
                given = _only_child(given)
            is_list = given is None or given.type != "tuple"
            return self._each([left, right], lambda pair: self._percent(*pair, is_list))
        return self._each([left, right], lambda pair: self._calculate(symbol, *pair))

    def _sum(self, operands: list[Constant]) -> Constant:
        first = operands[0].value
        if isinstance(first, int):
            return Constant(_bounded(sum(_number(o) for o in operands)))
        if isinstance(first, tuple):
            if not all(isinstance(o.value, tuple) for o in operands):
                raise TypeError
            self._spend(sum(len(o.value) for o in operands) * _CHARS_PER_ITEM)
            return Constant(tuple(item for o in operands for item in o.value))
        return self._joined(operands)

    def _calculate(self, symbol: str, left: Constant, right: Constant) -> Constant:
        if symbol == "*" and not isinstance(left.value, int) and isinstance(right.value, int):
            _refuse_own_name(left)
            size = _CHARS_PER_ITEM if isinstance(left.value, tuple) else 1
            self._spend(len(left.value) * max(right.value, 0) * size)
            return Constant(left.value * right.value, left.written, left.was_encoded)
        work = _ARITHMETIC.get(symbol)
        if work is None:
            raise LookupError
        return Constant(_bounded(work(_number(left), _number(right))))

    def _percent(self, template: Constant, given: Constant, is_list: bool) -> Constant:
        """``"%s" % value`` in its simple forms: a width could ask for a string of any size."""
        text = _text(template)
        if is_list and isinstance(given.value, tuple):
            raise TypeError  # a list is one value, and its text has brackets
        arguments = iter(given.value if isinstance(given.value, tuple) else (given,))
        pieces: list[Constant] = []
        end = 0
        for match in _PERCENT_RE.finditer(text):
            pieces.append(Constant(text[end : match.start()]))
            end = match.end()
            if match[1] or not match[2]:
                raise LookupError
            if match[2] == "%":
                pieces.append(Constant("%"))
                continue
            value = next(arguments, None)
            if value is None:
                raise LookupError
            if match[2] == "c" and isinstance(value.value, int):
                pieces.append(Constant(chr(value.value), was_encoded=True))
            else:
                pieces.append(_as_text([value]))
        pieces += [Constant(text[end:]), Constant("", template.written, template.was_encoded)]
        return self._joined(pieces)

    def _format(
        self, template: Constant, given: list[Constant], named: Mapping[str, Constant] = _NOTHING
    ) -> Constant:
        text = _text(template)
        pieces: list[Constant] = []
        end = following = 0
        for match in _BRACES_RE.finditer(text):
            pieces.append(Constant(text[end : match.start()]))
            end = match.end()
            if match[0] in ("{{", "}}"):
                pieces.append(Constant(match[0][0]))
                continue
            if match[1] is None:
                raise LookupError
            if match[1] and not match[1].isdecimal():
                pieces.append(_as_text([named[match[1]]]))
                continue
            pieces.append(_as_text([given[int(match[1] or following)]]))
            following += 1
        pieces += [Constant(text[end:]), Constant("", template.written, template.was_encoded)]
        return self._joined(pieces)

    def _item(self, node: Node, fold: Callable) -> Folded:
        value = fold(node.child_by_field_name("value"))
        keys = node.children_by_field_name("subscript")
        if len(keys) != 1 or not value.values:
            return UNKNOWN
        if keys[0].type != "slice":
            return self._each([value, fold(keys[0])], _item_at)
        bounds: list[int | None] = [None]
        for child in keys[0].children:
            if child.type == ":":
                bounds.append(None)
            elif child.type != "comment":
                bound = fold(child).only
                if bound is None or not isinstance(bound.value, int):
                    return UNKNOWN
                bounds[-1] = bound.value
        return self._each([value], lambda one: self._sliced(one[0], slice(*bounds)))

    def _sliced(self, constant: Constant, part: slice) -> Constant:
        if isinstance(constant.value, int):
            raise TypeError
        _refuse_own_name(constant)
        self._spend(len(constant.value))
        return Constant(constant.value[part], constant.written, constant.was_encoded)

    def _comprehension(
        self, code: PythonCode, node: Node, depth: int, scope: Mapping[str, Constant] | None
    ) -> Folded:
        """``(chr(c) for c in codes)``: one loop, one name and no condition."""
        body = node.child_by_field_name("body")
        clauses = [c for c in node.named_children if c != body and c.type != "comment"]
        if len(clauses) != 1 or clauses[0].type != "for_in_clause":
            return UNKNOWN
        target = clauses[0].child_by_field_name("left")
        given = self._fold(code, clauses[0].child_by_field_name("right"), depth, scope).only
        if given is None or target.type != "identifier":
            return UNKNOWN
        try:
            items = self._items(given)
        except (TypeError, LookupError):
            return UNKNOWN
        name = code.name(target)
        results = []
        for item in items:
            result = self._fold(code, body, depth, {**(scope or {}), name: item}).only
            if result is None:
                return UNKNOWN
            results.append(result)
        return _one(tuple(results))

    def _call(self, code: PythonCode, node: Node, fold: Callable) -> Folded:
        function = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        if function is None or arguments is None:
            return UNKNOWN
        is_generator = arguments.type == "generator_expression"
        given = [arguments] if is_generator else operands_of(arguments)
        named = {
            code.name(c.child_by_field_name("name")): fold(c.child_by_field_name("value"))
            for c in given
            if c.type == "keyword_argument"
        }
        positional = [c for c in given if c.type != "keyword_argument"]
        if function.type == "attribute":
            method = code.name(function.child_by_field_name("attribute"))
            base = fold(function.child_by_field_name("object"))
            if method in _METHODS and base.values:
                values = [base, *(fold(c) for c in positional)]
                return self._apply(_METHODS[method], method, values, named)
        names, is_certain = self._names_of(code, function)
        results = []
        for name in sorted(names & _FUNCTIONS.keys()):
            if name == "map" and len(positional) == 2:
                mapped, is_certain_too = self._names_of(code, positional[0])
                is_certain &= is_certain_too and mapped == {"chr"}
                values = [fold(positional[1])] if "chr" in mapped else [UNKNOWN]
                results.append(self._each(values, self._characters))
            else:
                values = [fold(c) for c in positional]
                results.append(self._apply(_FUNCTIONS[name], name, values, named))
        result = _either(results)
        return result if is_certain else Folded(result.values)

    def _apply(
        self, work: Callable, name: str, values: list[Folded], named: dict[str, Folded]
    ) -> Folded:
        if named and name == "format":
            first = len(values)
            return self._each(
                [*values, *named.values()],
                lambda given: self._format(
                    given[0], given[1:first], dict(zip(named, given[first:], strict=True))
                ),
            )
        if named:
            encoding = [named["encoding"]] if "encoding" in named else []
            errors = [named["errors"]] if "errors" in named else []
            if errors and not encoding and len(values) == 1:
                encoding = [Folded((Constant("utf-8"),), True)]
            values = [*values, *encoding, *errors]
            if name not in _TAKE_ENCODING or not named.keys() <= {"encoding", "errors"}:
                return UNKNOWN
        return self._each(values, lambda given: work(self, given))

    def _names_of(self, code: PythonCode, function: Node) -> tuple[set[str], bool]:
        """The names, without their modules, of the known functions that it can stand for, and
        whether it can be nothing else: anyone can write a ``chr`` that gives what they like."""
        if function.id not in self._called:
            known, is_certain = self._functions(code, function)
            node = function
            while node is not None and node.type == "attribute":
                name = code.name(node.child_by_field_name("attribute"))
                is_certain &= not self._is_redefined(name) and f".{name}" not in self._bindings
                node = node.child_by_field_name("object")
            is_certain &= (
                node is not None
                and node.type == "identifier"
                and not self._is_redefined(code.name(node))
            )
            names = {name.rpartition(".")[2] for name in known & STRING_MAKERS}
            self._called[function.id] = names, is_certain
        return self._called[function.id]

    def _is_redefined(self, name: str) -> bool:
        return self.is_all_open or name in self._open or name in self._bindings

    # Functions. Each gets the values of its arguments and raises ValueError, TypeError or
    # LookupError for anything but the plain case.

    def _characters(self, given: list[Constant]) -> Constant:
        """``map(chr, codes)``"""
        return Constant(
            tuple(Constant(chr(_number(c)), was_encoded=True) for c in self._items(given[0]))
        )

    def _join(self, given: list[Constant]) -> Constant:
        glue, pieces = given
        items = self._items(pieces)
        if not items:
            return Constant(glue.value[:0])
        spaced = [items[0]]
        for item in items[1:]:
            spaced += [glue, item]
        return self._joined(spaced)

    def _split(self, given: list[Constant]) -> Constant:
        text = _text(given[0])
        _refuse_own_name(given[0])
        self._spend(len(text))
        separator = _text(given[1]) if len(given) > 1 else None
        limit = _number(given[2]) if len(given) > 2 else -1
        is_limited = 0 <= limit <= _MAX_ITEMS
        pieces = text.split(separator, limit if is_limited else _MAX_ITEMS)
        if len(given) > 3 or (len(pieces) > _MAX_ITEMS and not is_limited):
            raise ValueError
        self._spend(len(pieces) * _CHARS_PER_ITEM)
        return Constant(tuple(Constant(piece, given[0].written) for piece in pieces))

    def _replace(self, given: list[Constant]) -> Constant:
        text, old, new = given[0].value, given[1].value, given[2].value
        if len(given) > 3 or isinstance(text, int | tuple):
            raise TypeError
        _refuse_own_name(given[0])
        self._spend(len(text) + text.count(old) * len(new))
        written = given[0].written + given[2].written
        return Constant(text.replace(old, new), written, given[0].was_encoded)

    def _changed(self, work: Callable[..., Scalar], given: list[Constant]) -> Constant:
        """A method that gives back at most a little more than it gets."""
        text = given[0].value
        if isinstance(text, int | tuple):
            raise TypeError
        _refuse_own_name(given[0])
        self._spend(len(text))
        return Constant(
            work(text, *(g.value for g in given[1:])), given[0].written, given[0].was_encoded
        )

    def _to_bytes(self, given: list[Constant]) -> Constant:
        """``bytes([1, 2])`` and ``bytes("x", "utf8")``"""
        value = given[0].value
        if len(given) > 1:
            return self._encode(given)
        if isinstance(value, tuple):
            return Constant(bytes(_number(item) for item in value), was_encoded=True)
        if isinstance(value, bytes):
            return given[0]
        raise TypeError

    def _to_text(self, given: list[Constant]) -> Constant:
        """``str(value)`` and ``str(data, "utf8")``"""
        if len(given) > 1:
            return self._decode(given)
        return _as_text(given)

    def _encode(self, given: list[Constant]) -> Constant:
        """``text.encode(name, errors)``"""
        text, name, errors = _text(given[0]), *_encoding_of(given)
        if name == "rot13":  # Python 2
            return self._decode(given)
        return self._in_encoding(given[0], text.encode, name, errors)

    def _decode(self, given: list[Constant]) -> Constant:
        """``data.decode(name, errors)`` and ``codecs.decode(data, name, errors)``"""
        data = given[0]
        name, errors = _encoding_of(given)
        if name == "rot13":
            _refuse_own_name(data)
            self._spend(len(_text(data)))
            return Constant(codecs.decode(_text(data), "rot13"), was_encoded=True)
        if name in _UNPACKERS:
            return self._unpack(name, [data])
        value = data.value.encode("utf-8") if isinstance(data.value, str) else data.value
        if not isinstance(value, bytes):
            raise TypeError
        return self._in_encoding(data, value.decode, name, errors)

    def _in_encoding(
        self, given: Constant, change: Callable[[str, str], Scalar], name: str, errors: str
    ) -> Constant:
        if name not in _CODECS or errors not in _ERROR_HANDLERS:
            raise LookupError
        self._spend(4 * len(given.value))  # at most four bytes for a character, or "\\xff"
        was_encoded = given.was_encoded or name not in _PLAIN_CODECS
        return Constant(change(name, errors), given.written, was_encoded)

    def _unpack(self, name: str, given: list[Constant]) -> Constant:
        data = given[0].value
        if len(given) > 1 or not data:
            raise TypeError  # other characters for "+" and "/", for example
        _refuse_own_name(given[0])
        if isinstance(data, str):
            data = data.encode("ascii", "replace")
        if not isinstance(data, bytes):
            raise TypeError
        self._spend(len(data))
        try:
            result = _UNPACKERS[name](data)
        except (binascii.Error, zlib.error, lzma.LZMAError, OSError, EOFError) as exc:
            raise ValueError from exc
        self._spend(len(result))
        return Constant(result, was_encoded=True)

    def _reverse(self, given: list[Constant]) -> Constant:
        return Constant(self._items(given[0])[::-1])

    def _dedent(self, given: list[Constant]) -> Constant:
        return self._changed(textwrap.dedent, given[:1])


def _unpacked(start: Callable[[], object]) -> Callable[[bytes], bytes]:
    """Decompress at most what a string may hold: a small input can ask for gigabytes."""

    def work(data: bytes) -> bytes:
        stream = start()
        text = stream.decompress(data, _MAX_CHARS + 1)
        if stream.unused_data or not stream.eof:
            raise ValueError  # some functions go on with what follows, others do not
        return text

    return work


_UNPACKERS: Mapping[str, Callable[[bytes], bytes]] = {
    **dict.fromkeys(
        ("b64decode", "standard_b64decode", "decodebytes", "decodestring", "a2b_base64"),
        binascii.a2b_base64,
    ),
    "urlsafe_b64decode": base64.urlsafe_b64decode,
    **dict.fromkeys(("unhexlify", "a2b_hex"), binascii.unhexlify),
    "fromhex": lambda data: bytes.fromhex(data.decode("ascii")),
    "b32decode": base64.b32decode,
    "b16decode": lambda data: base64.b16decode(data, casefold=True),
    "b85decode": base64.b85decode,
    "a85decode": base64.a85decode,
    # As the name of an encoding
    "hex": binascii.unhexlify,
    "base64": binascii.a2b_base64,
    **dict.fromkeys(("zlib", "zip"), _unpacked(zlib.decompressobj)),
    "bz2": _unpacked(bz2.BZ2Decompressor),
}


def _decompress(folder: StringFolder, given: list[Constant]) -> Constant:
    """The same name in zlib, gzip, bz2 and lzma: the data shows which it is."""
    data = given[0].value
    if not isinstance(data, bytes) or len(given) > 1:
        raise TypeError
    folder._spend(len(data))
    for start in (lambda: zlib.decompressobj(47), bz2.BZ2Decompressor, lzma.LZMADecompressor):
        try:
            result = _unpacked(start)(data)
        except (zlib.error, OSError, EOFError, lzma.LZMAError):
            continue
        folder._spend(len(result))
        return Constant(result, was_encoded=True)
    raise ValueError


_FUNCTIONS: Mapping[str, Callable[[StringFolder, list[Constant]], Constant]] = {
    **{
        name: lambda folder, given, name=name: folder._unpack(name, given)
        for name in _UNPACKERS
        if name not in ("hex", "base64", "zlib", "zip", "bz2")
    },
    "decompress": _decompress,
    "decode": StringFolder._decode,
    **dict.fromkeys(
        ("chr", "unichr"), lambda _, given: Constant(chr(_number(given[0])), was_encoded=True)
    ),
    "str": StringFolder._to_text,
    **dict.fromkeys(("bytes", "bytearray"), StringFolder._to_bytes),
    "reversed": StringFolder._reverse,
    **dict.fromkeys(("list", "tuple"), lambda folder, given: Constant(folder._items(given[0]))),
    "map": lambda *_: _raise(LookupError),
    "dedent": StringFolder._dedent,
    # What they make of a text is run as that text.
    **dict.fromkeys(("compile", "parse", "compile_command"), lambda _, given: given[0]),
}
_TAKE_ENCODING = frozenset({"str", "bytes", "bytearray", "decode", "encode"})
_METHODS: Mapping[str, Callable[[StringFolder, list[Constant]], Constant]] = {
    "join": StringFolder._join,
    "split": StringFolder._split,
    "replace": StringFolder._replace,
    "format": lambda folder, given: folder._format(given[0], given[1:]),
    "encode": StringFolder._encode,
    "decode": StringFolder._decode,
    **{
        name: lambda folder, given, name=name: folder._changed(
            lambda text, *more: getattr(text, name)(*more), given
        )
        for name in (
            *("lower", "upper", "swapcase", "title", "capitalize", "casefold"),
            *("strip", "lstrip", "rstrip", "removeprefix", "removesuffix"),
        )
    },
}
_PLAIN_CODECS = frozenset(
    {"utf_8", "utf8", "u8", "ascii", "us_ascii", "latin_1", "latin1", "iso_8859_1", "cp1252"}
)
_CODECS = _PLAIN_CODECS | {
    *("unicode_escape", "raw_unicode_escape", "utf_7"),
    *("utf_16", "utf_16_le", "utf_16_be", "utf_32", "utf_32_le", "utf_32_be"),
}
_ERROR_HANDLERS = frozenset({"strict", "ignore", "replace", "backslashreplace"})
_ARITHMETIC = {
    "-": operator.sub,
    "*": operator.mul,
    "^": operator.xor,
    "&": operator.and_,
    "|": operator.or_,
    "//": lambda a, b: a // b if b else _raise(ValueError),
    "%": lambda a, b: a % b if b else _raise(ValueError),
    ">>": lambda a, b: a >> b if 0 <= b < 64 else _raise(ValueError),
    "<<": lambda a, b: a << b if 0 <= b < 64 else _raise(ValueError),
}


def _encoding_of(given: Sequence[Constant]) -> tuple[str, str]:
    """The name of an encoding and what is done with errors, from the arguments behind the text."""
    if len(given) > 3:
        raise TypeError
    name = _text(given[1]) if len(given) > 1 else "utf-8"
    name = name.lower().replace("-", "_").removesuffix("_codec")
    name = {"rot_13": "rot13", "string_escape": "unicode_escape"}.get(name, name)
    return name, _text(given[2]) if len(given) > 2 else "strict"


def _with_single_braces(written: str, is_raw: bool = False) -> str:
    if is_raw:
        return written.replace("{{", "{").replace("}}", "}")
    return _DOUBLED_RE.sub(lambda m: m[1] or m[2], written)


def _refuse_own_name(constant: Constant) -> None:
    """The name of the module itself is not known, so neither is a part of it."""
    if _OWN_NAME.written[0] in constant.written:
        raise LookupError


def _raise(error: type[Exception]):
    raise error


def _one(value: Scalar | tuple[Constant, ...] | None) -> Folded:
    return UNKNOWN if value is None else Folded((Constant(value),), True)


def _distinct(values: Iterable[Constant]) -> tuple[Constant, ...]:
    # A list is only compared by identity: hashing a long one takes a while, however often it is.
    return tuple({id(v) if isinstance(v.value, tuple) else v: v for v in values}.values())


def _either(results: Sequence[Folded]) -> Folded:
    values = _distinct(value for result in results for value in result.values)
    is_complete = bool(results) and all(r.is_complete for r in results)
    return Folded(values[:_MAX_VALUES], is_complete and len(values) <= _MAX_VALUES)


def operands_of(node: Node) -> list[Node]:
    return [c for c in node.named_children if c.type != "comment"]


def _only_child(node: Node) -> Node | None:
    children = operands_of(node)
    return children[0] if len(children) == 1 else None


def is_sum(code: PythonCode, node: Node) -> bool:
    return node.type == "binary_operator" and (
        code.text(node.child_by_field_name("operator")) == "+"
    )


def sum_operands(code: PythonCode, node: Node) -> list[Node]:
    """``a``, ``b`` and ``c`` of ``a + b + c``, however many there are."""
    operands = []
    while is_sum(code, node):
        operands.append(node.child_by_field_name("right"))
        node = node.child_by_field_name("left")
    operands.append(node)
    return operands[::-1]


def _integer(written: str) -> int | None:
    written = written.lower().rstrip("l")
    if not _INTEGER_RE.fullmatch(written):
        return None
    try:
        if len(written) > 1 and written[0] == "0" and written.isdecimal():
            return int(written, 8)  # Python 2
        return _bounded(int(written, 0))
    except ValueError:
        return None


def _bounded(number: int) -> int:
    if abs(number) > _MAX_INTEGER:
        raise ValueError
    return number


def _number(constant: Constant) -> int:
    if not isinstance(constant.value, int):
        raise TypeError
    return constant.value


def _text(constant: Constant) -> str:
    if not isinstance(constant.value, str):
        raise TypeError
    return constant.value


def _item_at(given: list[Constant]) -> Constant:
    value = given[0].value
    _refuse_own_name(given[0])
    if isinstance(value, int):
        raise TypeError
    item = value[_number(given[1])]
    return item if isinstance(item, Constant) else Constant(item)


def _as_text(given: list[Constant]) -> Constant:
    """What ``str`` makes of a string or a number."""
    constant = given[0]
    if isinstance(constant.value, str):
        return constant
    if isinstance(constant.value, int):
        return Constant(str(constant.value))
    raise TypeError
