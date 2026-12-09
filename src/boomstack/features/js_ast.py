"""Find behaviour in JavaScript source with a syntax tree, so comments never count as code.

tree-sitter is error tolerant: a file with syntax errors still gives a tree, and the analysis goes
on with ``had_errors`` set. The walk is iterative because minified or hostile code can nest far
deeper than Python's recursion limit. Files over the per-file size cap, and files tree-sitter
cannot handle at all, get a regex pass instead, which can also match text inside comments; the
result says which method was used.

Observations keep their line number and a short excerpt of the source line. The source is
untrusted text; it is never evaluated.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import cache

import tree_sitter_javascript
from tree_sitter import Language, Node, Parser

from .patterns import is_base64_payload, public_ipv4_literals, sensitive_paths, url_hosts
from .schema import (
    KIND_BASE64_LITERAL,
    KIND_BASE64_STRING,
    KIND_BUFFER,
    KIND_BYTE_STRING,
    KIND_DYNAMIC_FUNCTION,
    KIND_ENV,
    KIND_EVAL,
    KIND_IP,
    KIND_MANGLED,
    KIND_MODULE,
    KIND_OS_CALL,
    KIND_SENSITIVE_PATH,
    KIND_URL,
    Observation,
)

# Enough to show and count a behaviour without storing every string of a minified bundle.
MAX_OBSERVATIONS_PER_KIND = 5
MAX_OBSERVATIONS_PER_FILE = 200
_EXCERPT_CHARS = 160
MAX_RELATIVE_REQUIRES = 500
# Methods of Node's vm module that compile and run a string. Only counted on an object named
# "vm": libraries define their own methods with these names (lodash has runInContext).
_VM_RUNNERS = frozenset({"runInThisContext", "runInNewContext", "runInContext", "compileFunction"})
_BYTE_ESCAPE_RE = re.compile(r"\\x([0-9A-Fa-f]{2})")
# Obfuscators hide words as byte escapes ("\x63\x6f\x6e..."). Lookup tables and regex ranges use
# escapes for accented or control characters instead, so only escapes of letters and digits count.
_MIN_HIDDEN_ALNUM = 4
# The standard way to reach the global object before globalThis existed; not dynamic code.
_GLOBAL_THIS_IDIOMS = frozenset({"return this", "return this;"})


def hides_text_in_escapes(raw: str) -> bool:
    """True if ``raw`` source text has at least four \\xHH escapes of letters or digits."""
    hidden = 0
    for match in _BYTE_ESCAPE_RE.finditer(raw):
        character = chr(int(match.group(1), 16))
        if character.isascii() and character.isalnum():
            hidden += 1
            if hidden >= _MIN_HIDDEN_ALNUM:
                return True
    return False


@cache
def _parser() -> Parser:
    return Parser(Language(tree_sitter_javascript.language()))


@dataclass(slots=True)
class FileAnalysis:
    path: str
    method: str  # "ast" or "regex"
    had_errors: bool = False
    observations: list[Observation] = field(default_factory=list)
    relative_requires: list[str] = field(default_factory=list)  # "./x", "../y"
    _counts: dict[str, int] = field(default_factory=dict)

    def add(self, kind: str, line: int, excerpt: str, detail: str = "") -> None:
        # Each module name matters (http and child_process are different findings); for the
        # other kinds a few examples per file are enough, however many values a file holds.
        key = f"{kind}\0{detail}" if kind == KIND_MODULE else kind
        count = self._counts.get(key, 0)
        self._counts[key] = count + 1
        if count < MAX_OBSERVATIONS_PER_KIND and len(self.observations) < MAX_OBSERVATIONS_PER_FILE:
            self.observations.append(Observation(kind, self.path, line, excerpt, detail=detail))

    def add_relative_require(self, name: str) -> None:
        if len(self.relative_requires) < MAX_RELATIVE_REQUIRES:
            self.relative_requires.append(name)

    def finish(self) -> FileAnalysis:
        # "os.x()" means the operating-system module only where the file loads it; in minified
        # code "os" is often just a short variable name.
        if not any(o.kind == KIND_MODULE and o.detail == "os" for o in self.observations):
            self.observations = [o for o in self.observations if o.kind != KIND_OS_CALL]
        return self


def normalise_module(name: str) -> str:
    """ "node:fs" -> "fs", "axios/lib/x" -> "axios", "@a/b/c" -> "@a/b"; "fs/promises" kept."""
    name = name.removeprefix("node:")
    if name == "fs/promises":
        return name
    parts = name.split("/")
    if name.startswith("@") and len(parts) > 1:
        return "/".join(parts[:2])
    return parts[0]


def analyse_js(path: str, source: str, *, use_tree: bool = True) -> FileAnalysis:
    if use_tree:
        try:
            return _analyse_tree(path, source)
        except (RecursionError, MemoryError, ValueError):
            pass
    return _analyse_regex(path, source)


def _line_text(lines: list[str], row: int) -> str:
    return lines[row].strip()[:_EXCERPT_CHARS] if 0 <= row < len(lines) else ""


def _text(node: Node | None) -> str:
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", "replace")


def _string_content(node: Node) -> str:
    """Literal text of a string or template, escapes as written, substitutions left out."""
    return "".join(
        _text(c) for c in node.children if c.type in ("string_fragment", "escape_sequence")
    )


_SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}


def _unescape(sequence: str) -> str:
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
    if body[:1] in ("\n", "\r", " ", " "):
        return ""  # line continuation
    return _SIMPLE_ESCAPES.get(body, body)


def _string_value(node: Node) -> str | None:
    """The value a string literal evaluates to, or None if it is not a constant.

    Module names are compared after decoding, because ``require('child\\x5fprocess')`` loads
    child_process: comparing the text as written would let an escape hide the module. A template
    literal without substitutions is a constant too.
    """
    if node.type == "template_string":
        if any(c.type == "template_substitution" for c in node.children):
            return None
    elif node.type != "string":
        return None
    parts = []
    for child in node.children:
        if child.type == "string_fragment":
            parts.append(_text(child))
        elif child.type == "escape_sequence":
            parts.append(_unescape(_text(child)))
    return "".join(parts)


def _string_arguments(call: Node) -> list[str | None]:
    """Each argument's value if it is a constant string, else None."""
    arguments = call.child_by_field_name("arguments")
    if arguments is None:
        return []
    return [_string_value(c) for c in arguments.children if c.is_named]


def _module_argument(call: Node) -> str | None:
    arguments = _string_arguments(call)
    return arguments[0] if arguments else None


def _is_dynamic_function(call: Node) -> bool:
    arguments = _string_arguments(call)
    return not (
        len(arguments) == 1
        and arguments[0] is not None
        and arguments[0].strip() in _GLOBAL_THIS_IDIOMS
    )


def _analyse_tree(path: str, source: str) -> FileAnalysis:
    tree = _parser().parse(source.encode("utf-8", "replace"))
    root = tree.root_node
    result = FileAnalysis(path, "ast", had_errors=root.has_error)
    lines = source.splitlines()

    def add(kind: str, node: Node, detail: str = "") -> None:
        row = node.start_point.row
        result.add(kind, row + 1, _line_text(lines, row), detail)

    def add_module(name: str, node: Node) -> None:
        if name.startswith(("./", "../")):
            result.add_relative_require(name)
        else:
            add(KIND_MODULE, node, normalise_module(name))

    stack = [root]
    while stack:
        node = stack.pop()
        kind = node.type
        if kind == "call_expression":
            function = node.child_by_field_name("function")
            if function is not None:
                is_require = function.type == "identifier" and _text(function) == "require"
                if is_require or function.type == "import":
                    name = _module_argument(node)
                    if name is not None:
                        add_module(name, node)
                elif function.type == "identifier" and _text(function) == "Function":
                    if _is_dynamic_function(node):
                        add(KIND_DYNAMIC_FUNCTION, node)
                elif function.type == "member_expression":
                    target = _text(function.child_by_field_name("object"))
                    member = _text(function.child_by_field_name("property"))
                    if target == "os":
                        add(KIND_OS_CALL, node, member)
                    elif target == "Buffer" and member == "from":
                        add(KIND_BUFFER, node)
                    elif target == "vm" and member in _VM_RUNNERS:
                        add(KIND_DYNAMIC_FUNCTION, node, member)
        elif kind in ("import_statement", "export_statement"):
            source_node = node.child_by_field_name("source")
            if source_node is not None and source_node.type == "string":
                add_module(_string_content(source_node), node)
        elif kind == "new_expression":
            constructor = _text(node.child_by_field_name("constructor"))
            dynamic = constructor == "Function" and _is_dynamic_function(node)
            if dynamic or constructor == "vm.Script":
                add(KIND_DYNAMIC_FUNCTION, node)
            elif constructor == "Buffer":
                add(KIND_BUFFER, node)
        elif kind == "member_expression":
            if (
                _text(node.child_by_field_name("object")) == "process"
                and _text(node.child_by_field_name("property")) == "env"
            ):
                add(KIND_ENV, node)
        elif kind == "subscript_expression":
            index = node.child_by_field_name("index")
            if (
                _text(node.child_by_field_name("object")) == "process"
                and index is not None
                and index.type == "string"
                and _string_content(index) == "env"
            ):
                add(KIND_ENV, node)
        elif kind == "identifier":
            name = _text(node)
            if name == "eval":
                add(KIND_EVAL, node)
            elif name.startswith("_0x"):
                add(KIND_MANGLED, node, name[:40])
        elif kind in ("string", "template_string"):
            _check_string(result, node, lines)
        stack.extend(reversed(node.children))
    return result.finish()


def _check_string(result: FileAnalysis, node: Node, lines: list[str]) -> None:
    content = _string_content(node)
    row = node.start_point.row
    line, excerpt = row + 1, _line_text(lines, row)
    if hides_text_in_escapes(content):
        result.add(KIND_BYTE_STRING, line, excerpt)
    if content == "base64":
        result.add(KIND_BASE64_LITERAL, line, excerpt)
    elif is_base64_payload(content):
        result.add(KIND_BASE64_STRING, line, excerpt)
    for address in public_ipv4_literals(content):
        result.add(KIND_IP, line, excerpt, address)
    for host in url_hosts(content):
        result.add(KIND_URL, line, excerpt, host)
    for path in sensitive_paths(content):
        result.add(KIND_SENSITIVE_PATH, line, excerpt, path)


# Regex pass, for files too large for a tree. It cannot tell code from comments.
_REQUIRE_RE = re.compile(
    r"""\b(?:require|import)\s*\(\s*['"`]([^'"`\n]{1,214})['"`]|\bfrom\s+['"]([^'"\n]{1,214})['"]"""
)
_ESCAPE_RE = re.compile(r"\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f]{1,8}\}|u[0-9A-Fa-f]{4}|.)", re.DOTALL)


def _decode_escapes(text: str) -> str:
    return _ESCAPE_RE.sub(lambda m: _unescape(m.group(0)), text)


_STRING_RE = re.compile(r"""'([^'\\\n]|\\.){0,4096}'|"([^"\\\n]|\\.){0,4096}\"""")
_REGEX_CHECKS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (KIND_ENV, re.compile(r"\bprocess\s*(?:\.\s*env\b|\[\s*['\"]env['\"]\s*\])")),
    (KIND_EVAL, re.compile(r"\beval\s*\(")),
    (KIND_DYNAMIC_FUNCTION, re.compile(r"\bnew\s+Function\s*\(|\bvm\s*\.\s*runIn\w*Context\b")),
    (KIND_BUFFER, re.compile(r"\bBuffer\s*\.\s*from\s*\(|\bnew\s+Buffer\s*\(")),
    (KIND_MANGLED, re.compile(r"\b_0x[0-9a-fA-F]+")),
    (KIND_OS_CALL, re.compile(r"\bos\s*\.\s*[A-Za-z_]\w*\s*\(")),
)


def _analyse_regex(path: str, source: str) -> FileAnalysis:
    result = FileAnalysis(path, "regex")
    for row, line in enumerate(source.splitlines()):
        excerpt = line.strip()[:_EXCERPT_CHARS]
        for match in _REQUIRE_RE.finditer(line):
            name = match.group(1) or match.group(2)
            if "${" in name:
                continue  # a template with substitutions is not a constant module name
            name = _decode_escapes(name)
            if name.startswith(("./", "../")):
                result.add_relative_require(name)
            else:
                result.add(KIND_MODULE, row + 1, excerpt, normalise_module(name))
        for kind, pattern in _REGEX_CHECKS:
            if pattern.search(line):
                result.add(kind, row + 1, excerpt)
        for match in _STRING_RE.finditer(line):
            content = match.group(0)[1:-1]
            if hides_text_in_escapes(content):
                result.add(KIND_BYTE_STRING, row + 1, excerpt)
            if content == "base64":
                result.add(KIND_BASE64_LITERAL, row + 1, excerpt)
            elif is_base64_payload(content):
                result.add(KIND_BASE64_STRING, row + 1, excerpt)
        for address in public_ipv4_literals(line):
            result.add(KIND_IP, row + 1, excerpt, address)
        for host in url_hosts(line):
            result.add(KIND_URL, row + 1, excerpt, host)
        for found in sensitive_paths(line):
            result.add(KIND_SENSITIVE_PATH, row + 1, excerpt, found)
    return result.finish()
