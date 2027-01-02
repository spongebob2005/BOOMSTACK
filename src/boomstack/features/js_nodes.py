"""What every reader of a JavaScript or TypeScript syntax tree needs: the grammars, and what a node
stands for once escapes, parentheses and types are out of the way.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable

import tree_sitter_javascript
import tree_sitter_typescript
from tree_sitter import Language, Node

from .syntax_tree import SourceParser, node_text

NAME_TYPES = frozenset(
    {"identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"}
)
FUNCTION_LITERALS = frozenset({"arrow_function", "function_expression", "generator_function"})
# "a.b", which is a nested_identifier in the TypeScript declaration "import e = globalThis.eval".
MEMBERS = frozenset({"member_expression", "subscript_expression", "nested_identifier"})
_OPERATIONS = frozenset({"await_expression", "binary_expression", "unary_expression"})
# "x as T", "x satisfies T", "x!" and "f<T>" are x and f at run time.
TYPED = frozenset(
    {"as_expression", "satisfies_expression", "non_null_expression", "instantiation_expression"}
)
CLASSES = frozenset({"class_declaration", "abstract_class_declaration", "class"})
CLASS_NAME = "type_identifier"  # in TypeScript; in JavaScript it is like any other name
FIELDS = frozenset({"field_definition", "public_field_definition"})  # the second in TypeScript
DECLARATIONS = frozenset({"function_declaration", "generator_function_declaration"})
FUNCTIONS = FUNCTION_LITERALS | DECLARATIONS | {"method_definition"}
_SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
_LINE_BREAKS = ("\n", "\r", "\N{LINE SEPARATOR}", "\N{PARAGRAPH SEPARATOR}")
_ESCAPE_RE = re.compile(r"\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f]{1,8}\}|u[0-9A-Fa-f]{4}|.)", re.DOTALL)
_LONE_CARRIAGE_RETURN_RE = re.compile(r"\r(?!\n)")
# What JavaScript takes for a space and the parser does not take for one everywhere.
_ODD_SPACES = dict.fromkeys(
    [0x0, 0xB, 0xC, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x202F, 0x205F, 0x3000, 0xFEFF], " "
)
JAVASCRIPT = SourceParser(Language(tree_sitter_javascript.language()))  # with JSX
TYPESCRIPT = SourceParser(Language(tree_sitter_typescript.language_typescript()))
TSX = SourceParser(Language(tree_sitter_typescript.language_tsx()))  # does not know "<T>x"
_GRAMMARS = {
    **dict.fromkeys((".js", ".cjs", ".mjs", ".jsx"), JAVASCRIPT),
    **dict.fromkeys((".ts", ".mts", ".cts"), TYPESCRIPT),
    ".tsx": TSX,
}


def unescape(sequence: str) -> str:
    """The character a JavaScript escape sequence stands for (``\\x5f`` is ``_``)."""
    body = sequence[1:]
    try:
        if body[:1] == "x" and len(body) == 3:
            return chr(int(body[1:], 16))
        if body[:2] == "u{" and body.endswith("}"):
            return chr(int(body[2:-1], 16))
        if body[:1] == "u" and len(body) == 5:
            return chr(int(body[1:], 16))
    except (ValueError, OverflowError):
        return ""
    if body[:1] in _LINE_BREAKS:
        return ""  # line continuation
    return _SIMPLE_ESCAPES.get(body, body)


def decode_escapes(text: str) -> str:
    """``text`` as written in source, with its JavaScript escapes decoded."""
    return _ESCAPE_RE.sub(lambda m: unescape(m.group(0)), text)


def grammars_for(path: str, for_bun: bool) -> tuple[SourceParser, ...]:
    """The grammars for a file by its extension; the first one that fits is the right one.

    Without a known extension a file is JavaScript for Node and TypeScript for Bun. In a scan for
    Bun it can be run by either, as commands can ask for node. Code that is valid in both languages
    does the same in both.
    """
    known = _GRAMMARS.get(posixpath.splitext(path)[1].lower())
    if known:
        return (known,)
    return (JAVASCRIPT, TSX, TYPESCRIPT) if for_bun else (JAVASCRIPT,)


def as_node_reads(source: str) -> str:
    """The source, respelled where the parser would take code for a comment and Node would not.

    The parser ends a first line such as "#!/usr/bin/env node", and a comment that starts with
    "<!--" or "-->", only at a line feed, where JavaScript also ends them at a carriage return. It
    stops at a zero byte inside a comment, and it does not know every space of JavaScript.
    """
    if source.startswith("#!"):
        source = "//" + source[2:]
    return _LONE_CARRIAGE_RETURN_RE.sub("\n", source.translate(_ODD_SPACES))


def function_code(parameters: Iterable[str], body: str) -> str:
    """What ``new Function("a", "b", "return a + b")`` makes of its arguments.

    A default value of a parameter is code as well.
    """
    return f"(function ({','.join(filter(None, parameters))}\n) {{\n{body}\n}})"


def name_of(source: bytes, node: Node | None) -> str:
    """The name an identifier stands for: ``r\\u0065quire`` is "require"."""
    text = node_text(source, node)
    return decode_escapes(text) if "\\" in text else text


def operands_of(node: Node) -> list[Node]:
    """The named children of ``node``, comments left out."""
    return [c for c in node.children if c.is_named and c.type != "comment"]


def string_value(source: bytes, node: Node | None) -> str | None:
    """The string an expression evaluates to, or None if it is not a constant one.

    A template literal without substitutions is a constant too, and so is ``'child_' + 'process'``.
    """
    parts = []  # from the last to the first
    pending = [node]
    while pending:
        node = unwrap(pending.pop())
        if node is None:
            return None
        if node.type == "binary_expression":
            if node_text(source, node.child_by_field_name("operator")) != "+":
                return None
            pending += [node.child_by_field_name("left"), node.child_by_field_name("right")]
            continue
        value = literal_value(source, node)
        if value is None:
            return None
        parts.append(value)
    return "".join(reversed(parts))


def literal_value(source: bytes, node: Node) -> str | None:
    if node.type == "template_string":
        if any(c.type == "template_substitution" for c in node.children):
            return None
    elif node.type != "string":
        return None
    parts = []
    for child in node.children:
        if child.type == "string_fragment":
            parts.append(node_text(source, child))
        elif child.type == "escape_sequence":
            parts.append(unescape(node_text(source, child)))
    return "".join(parts)


def unwrap(node: Node | None, assigned: list[int] | None = None) -> Node | None:
    """``(x)``, ``(0, x)`` and ``(y = x)`` evaluate to ``x``, and so does ``x`` with a type.

    What is assigned on the way is added to ``assigned``, by the number of its node.
    """
    while node is not None:
        if node.type in TYPED:
            node = next(iter(operands_of(node)), None)
        elif node.type in ("parenthesized_expression", "sequence_expression", "type_assertion"):
            inner = operands_of(node)
            node = inner[-1] if inner else None
        elif node.type == "assignment_expression":
            node = node.child_by_field_name("right")
            if assigned is not None and node is not None:
                assigned.append(node.id)
        else:
            break
    return node


def last_operand(node: Node | None) -> Node | None:
    """What a call or a "." after ``node`` applies to.

    The parser reads "a / b!(c)" as "(a / b)!(c)", but it is b that gets called.
    """
    if node is None or node.type != "non_null_expression":
        return node
    node = next(iter(operands_of(node)), None)
    while node is not None and node.type in _OPERATIONS:
        node = next(reversed(operands_of(node)), None)
    return node


def member_name(source: bytes, node: Node | None) -> str | None:
    """The name a callee or constructor reaches: ``f``, ``a.f`` and ``a['f']`` all give "f"."""
    node = unwrap(node)
    if node is None:
        return None
    if node.type == "identifier":
        return name_of(source, node)
    if node.type in ("member_expression", "nested_identifier"):
        return name_of(source, node.child_by_field_name("property"))
    if node.type == "subscript_expression":
        return string_value(source, node.child_by_field_name("index"))
    return None


def object_of(node: Node | None) -> Node | None:
    node = unwrap(node)
    if node is not None and node.type in MEMBERS:
        return last_operand(node.child_by_field_name("object"))
    return None


def callee_of(call: Node) -> Node | None:
    return last_operand(call.child_by_field_name("function"))


def key_text(source: bytes, key: Node | None) -> str:
    if key is None:
        return ""
    if key.type in ("property_identifier", *NAME_TYPES):
        return name_of(source, key)
    if key.type == "computed_property_name":
        key = next(iter(operands_of(key)), None)
    return string_value(source, key) or ""


def parameters_of(function: Node) -> list[Node]:
    """Without the types of TypeScript."""
    given = function.child_by_field_name("parameters")
    only = function.child_by_field_name("parameter")  # name => name.length
    parts = operands_of(given) if given is not None else [only] if only is not None else []
    return [part.child_by_field_name("pattern") or part for part in parts]


def constructor_of(node: Node) -> Node | None:
    return node.child_by_field_name("constructor")
