"""Find behaviour in JavaScript source with a syntax tree, so comments never count as code.

tree-sitter is error tolerant: a file with syntax errors still gives a tree, and the analysis goes
on with ``had_errors`` set. The walk is iterative because minified or hostile code can nest far
deeper than Python's recursion limit. Files over the per-file size cap, and files tree-sitter
cannot handle at all, get a regex pass instead, which can also match text inside comments; the
result says which method was used.

String values are compared after decoding JavaScript escapes, because ``'child\\x5fprocess'`` is
the string child_process: comparing the text as written would let one escape hide a module, a
path or an address. Calls are recognised however the function is reached (``eval``,
``globalThis.eval``, ``globalThis['eval']``), since obfuscators reach functions indirectly.

At the deadline of the scan the analysis of a file stops and gives what it has found so far.

Observations keep their line number and a short excerpt of the source line. The source is
untrusted text; it is never evaluated.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Iterable, Iterator, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from typing import TypeVar

import tree_sitter_javascript
from tree_sitter import Language, Node, Parser, Tree

from ..deadline import NO_DEADLINE, Deadline, OutOfTime
from .patterns import is_base64_payload, public_ipv4_literals, sensitive_paths, url_hosts
from .schema import (
    BASE64_MODULES,
    CRYPTO_MODULES,
    FILE_SYSTEM_MODULES,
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
    NETWORK_MODULES,
    PROCESS_MODULES,
    Capability,
    Observation,
)

# Enough to show and count a behaviour without storing every string of a minified bundle.
MAX_OBSERVATIONS_PER_KIND = 5
MAX_OBSERVATIONS_PER_FILE = 200
_EXCERPT_CHARS = 160
# The modules the features and plugins look at. The file-wide cap never hides the first sighting
# of one of these, or of any observation kind: only extra examples are dropped.
_FEATURE_MODULES = (
    NETWORK_MODULES | PROCESS_MODULES | FILE_SYSTEM_MODULES | CRYPTO_MODULES | BASE64_MODULES
) | {"os"}
_MODULE_CAPABILITIES: Mapping[str, Capability] = {
    **dict.fromkeys(PROCESS_MODULES, Capability.PROCESS),
    **dict.fromkeys(NETWORK_MODULES, Capability.NETWORK),
    **dict.fromkeys(FILE_SYSTEM_MODULES, Capability.FILE_SYSTEM),
    **dict.fromkeys(CRYPTO_MODULES, Capability.CRYPTO),
}
_KIND_CAPABILITIES: Mapping[str, Capability] = {
    KIND_ENV: Capability.ENVIRONMENT,
    KIND_OS_CALL: Capability.SYSTEM_INFO,
    KIND_EVAL: Capability.DYNAMIC_CODE,
    KIND_DYNAMIC_FUNCTION: Capability.DYNAMIC_CODE,
    KIND_IP: Capability.IP_LITERAL,
    KIND_SENSITIVE_PATH: Capability.SENSITIVE_PATH,
    KIND_MANGLED: Capability.MANGLED_NAMES,
    KIND_BYTE_STRING: Capability.ESCAPED_TEXT,
    KIND_BASE64_STRING: Capability.ENCODED_PAYLOAD,
}
# Methods of Node's vm module that compile and run a string. Only counted on the vm module itself:
# libraries define their own methods with these names (lodash has runInContext).
_VM_RUNNERS = frozenset({"runInThisContext", "runInNewContext", "runInContext", "compileFunction"})
# process.binding() reaches the internals of a built-in module without loading the module.
_BINDING_MODULES = {
    "spawn_sync": "child_process",
    "process_wrap": "child_process",
    "tcp_wrap": "net",
    "udp_wrap": "dgram",
    "fs": "fs",
}
# Objects through which code reaches the process object or the module loader.
_GLOBAL_OBJECTS = frozenset({"globalThis", "global", "window", "self"})
_PROCESS_OBJECTS = frozenset({"process", "global.process", "globalThis.process", "window.process"})
# Longer than any object name compared with, spaces and line breaks between its parts included.
_MAX_OBJECT_BYTES = 200
_LOADERS = frozenset({"require", "_load"})
_BYTE_ESCAPE_RE = re.compile(r"\\x([0-9A-Fa-f]{2})")
# Obfuscators hide words as byte escapes ("\x63\x6f\x6e..."). Lookup tables and regex ranges use
# escapes for accented or control characters instead, so only escapes of letters and digits count.
_MIN_HIDDEN_ALNUM = 4
# Code compiled from a constant string (Function('return this'), the TypeScript idiom
# Function('s', 'return import(s)')) is visible in the file, so it is analysed in place instead of
# being reported as dynamic code. Nesting deeper than this is reported as dynamic.
_MAX_CONSTANT_CODE_DEPTH = 3
_SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
_LINE_BREAKS = ("\n", "\r", "\N{LINE SEPARATOR}", "\N{PARAGRAPH SEPARATOR}")
_ESCAPE_RE = re.compile(r"\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f]{1,8}\}|u[0-9A-Fa-f]{4}|.)", re.DOTALL)


# The parser asks for the source in pieces, because it only reports its progress when it does.
_PARSER_READ_BYTES = 64 * 1024
# Nodes, lines or strings between two looks at the clock: a few milliseconds of work.
_STEPS_PER_CHECK = 1000

T = TypeVar("T")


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


def is_relative_specifier(specifier: str) -> bool:
    """True for "./x", "../x", "." and ".." (with either slash), which Node resolves as paths."""
    normal = specifier.replace("\\", "/")
    return normal in (".", "..") or normal.startswith(("./", "../"))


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
    if body[:1] in _LINE_BREAKS:
        return ""  # line continuation
    return _SIMPLE_ESCAPES.get(body, body)


def decode_escapes(text: str) -> str:
    """``text`` as written in source, with its JavaScript escapes decoded."""
    return _ESCAPE_RE.sub(lambda m: _unescape(m.group(0)), text)


_LANGUAGE = Language(tree_sitter_javascript.language())


class _ThreadParser(threading.local):
    """One parser per thread: a parser keeps state while it works and must not be shared."""

    def __init__(self) -> None:
        self.parser = Parser(_LANGUAGE)


_THREAD = _ThreadParser()


def _parse(source: bytes, deadline: Deadline) -> Tree:
    parser = _THREAD.parser

    def progress(*_: object) -> bool:
        deadline.check()
        return False  # go on

    try:
        return parser.parse(
            lambda at, _: source[at : at + _PARSER_READ_BYTES], progress_callback=progress
        )
    except BaseException:
        # Without this, the parser would go on with this file when it is given the next one.
        parser.reset()
        raise


@dataclass(slots=True)
class FileAnalysis:
    path: str
    method: str  # "ast" or "regex"
    had_errors: bool = False
    observations: list[Observation] = field(default_factory=list)
    relative_requires: list[str] = field(default_factory=list)  # "./x", "../y", "."
    package_requires: list[str] = field(default_factory=list)  # "name", "@scope/name/sub"
    _counts: dict[str, int] = field(default_factory=dict)
    _seen_specifiers: set[str] = field(default_factory=set)

    def add(self, kind: str, line: int, excerpt: str, detail: str = "") -> None:
        # Each module name matters (http and child_process are different findings); for the
        # other kinds a few examples per file are enough, however many values a file holds.
        key = f"{kind}\0{detail}" if kind == KIND_MODULE else kind
        count = self._counts.get(key, 0)
        self._counts[key] = count + 1
        if count >= MAX_OBSERVATIONS_PER_KIND:
            return
        if len(self.observations) >= MAX_OBSERVATIONS_PER_FILE and (
            count > 0 or (kind == KIND_MODULE and detail not in _FEATURE_MODULES)
        ):
            return
        if kind == KIND_MODULE:
            capability = _MODULE_CAPABILITIES.get(detail)
        else:
            capability = _KIND_CAPABILITIES.get(kind)
        self.observations.append(
            Observation(kind, self.path, line, excerpt, detail=detail, capability=capability)
        )

    def add_specifier(self, specifier: str) -> None:
        """Remember a loaded module for reachability; every distinct one is kept."""
        if specifier in self._seen_specifiers:
            return
        self._seen_specifiers.add(specifier)
        if is_relative_specifier(specifier):
            self.relative_requires.append(specifier)
        elif not specifier.startswith("node:"):
            self.package_requires.append(specifier)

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


def analyse_js(
    path: str, source: str, *, use_tree: bool = True, deadline: Deadline = NO_DEADLINE
) -> FileAnalysis:
    if use_tree:
        result = FileAnalysis(path, "ast")
        try:
            with suppress(OutOfTime):  # what was found before is kept
                _analyse_tree(result, source, deadline)
            return result.finish()
        except (RecursionError, MemoryError, ValueError):
            pass
    result = FileAnalysis(path, "regex")
    with suppress(OutOfTime):
        _analyse_regex(result, source, deadline)
    return result.finish()


def _as_node_reads(source: str) -> str:
    """The source without two things that make the parser take code for a comment.

    It ends a first line such as "#!/usr/bin/env node" only at a line feed, where JavaScript also
    ends it at a carriage return, and it stops at a zero byte inside a comment.
    """
    if source.startswith("#!"):
        source = "//" + source[2:]
    return source.replace("\0", " ")


class _Excerpts:
    """The shortened source lines shown as evidence.

    Each is made once: a minified file can hold hundreds of thousands of strings on one line, and
    copying that line for every one of them would take hours.
    """

    def __init__(self, source: str) -> None:
        self._lines = source.splitlines()
        self._made: dict[int, str] = {}

    def __getitem__(self, row: int) -> str:
        if row not in self._made:
            line = self._lines[row] if 0 <= row < len(self._lines) else ""
            self._made[row] = line.strip()[:_EXCERPT_CHARS]
        return self._made[row]


def _text(source: bytes, node: Node | None) -> str:
    """The source text of ``node``, or "" for None.

    Not ``node.text``: for a source that the parser reads in pieces, that reads a whole piece again
    for every node.
    """
    if node is None:
        return ""
    return source[node.start_byte : node.end_byte].decode("utf-8", "replace")


def _object_text(source: bytes, node: Node | None) -> str:
    """The text of the object a member is read from, or "" if it is too long to be a known one.

    Every link of a chain such as ``a.b.c`` has the whole chain before it as its object, so
    copying each one would take quadratic time.
    """
    if node is None or node.end_byte - node.start_byte > _MAX_OBJECT_BYTES:
        return ""
    return _text(source, node)


def _string_content(source: bytes, node: Node) -> str:
    """Literal text of a string or template, escapes as written, substitutions left out."""
    return "".join(
        _text(source, c) for c in node.children if c.type in ("string_fragment", "escape_sequence")
    )


def _string_value(source: bytes, node: Node | None) -> str | None:
    """The value a string literal evaluates to, or None if it is not a constant.

    A template literal without substitutions is a constant too.
    """
    if node is None:
        return None
    if node.type == "template_string":
        if any(c.type == "template_substitution" for c in node.children):
            return None
    elif node.type != "string":
        return None
    parts = []
    for child in node.children:
        if child.type == "string_fragment":
            parts.append(_text(source, child))
        elif child.type == "escape_sequence":
            parts.append(_unescape(_text(source, child)))
    return "".join(parts)


def _string_arguments(source: bytes, call: Node) -> list[str | None]:
    """Each argument's value if it is a constant string, else None."""
    arguments = call.child_by_field_name("arguments")
    if arguments is None:
        return []
    return [_string_value(source, c) for c in arguments.children if c.is_named]


def _first_string_argument(source: bytes, call: Node) -> str | None:
    arguments = _string_arguments(source, call)
    return arguments[0] if arguments else None


def _unwrap(node: Node | None) -> Node | None:
    """``(x)`` and ``(0, x)`` evaluate to ``x``."""
    while node is not None and node.type in ("parenthesized_expression", "sequence_expression"):
        inner = [c for c in node.children if c.is_named]
        node = inner[-1] if inner else None
    return node


def _member_name(source: bytes, node: Node | None) -> str | None:
    """The name a callee or constructor reaches: ``f``, ``a.f`` and ``a['f']`` all give "f"."""
    node = _unwrap(node)
    if node is None:
        return None
    if node.type == "identifier":
        return _text(source, node)
    if node.type == "member_expression":
        return _text(source, node.child_by_field_name("property"))
    if node.type == "subscript_expression":
        return _string_value(source, node.child_by_field_name("index"))
    return None


def _object_of(node: Node | None) -> Node | None:
    node = _unwrap(node)
    if node is not None and node.type in ("member_expression", "subscript_expression"):
        return node.child_by_field_name("object")
    return None


def _is_vm_module(source: bytes, node: Node | None) -> bool:
    if node is None:
        return False
    if _object_text(source, node) == "vm":
        return True
    return node.type == "call_expression" and _first_string_argument(source, node) in (
        "vm",
        "node:vm",
    )


def _analyse_tree(result: FileAnalysis, code: str, deadline: Deadline, depth: int = 0) -> None:
    code = _as_node_reads(code)
    source = code.encode("utf-8", "replace")
    root = _parse(source, deadline).root_node
    result.had_errors = root.has_error
    excerpts = _Excerpts(code)

    def add(kind: str, node: Node, detail: str = "") -> None:
        row = node.start_point.row
        result.add(kind, row + 1, excerpts[row], detail)

    def add_module(name: str, node: Node) -> None:
        result.add_specifier(name)
        if not is_relative_specifier(name):
            add(KIND_MODULE, node, normalise_module(name))

    def compiled(node: Node, code_index: int, detail: str = "") -> None:
        """Code built from strings: analysed in place if constant, else reported as dynamic."""
        arguments = _string_arguments(source, node)
        text = arguments[code_index] if arguments else ""
        if text is None or (arguments and None in arguments[:code_index]):
            add(KIND_DYNAMIC_FUNCTION, node, detail)
            return
        if depth >= _MAX_CONSTANT_CODE_DEPTH:
            add(KIND_DYNAMIC_FUNCTION, node, detail)
            return
        # Wrapped in a function so that a body with "return" parses as it would at run time.
        inner = FileAnalysis(result.path, "ast")
        _analyse_tree(inner, f"(function () {{\n{text}\n}})", deadline, depth + 1)
        inner.finish()
        row = node.start_point.row
        for o in inner.observations:
            result.add(o.kind, row + 1, excerpts[row], o.detail)
        for specifier in [*inner.relative_requires, *inner.package_requires]:
            result.add_specifier(specifier)

    stack = [root]
    visited = 0
    while stack:
        node = stack.pop()
        visited += 1
        if visited % _STEPS_PER_CHECK == 0:
            deadline.check()
        kind = node.type
        if kind == "call_expression":
            _check_call(source, node, add, add_module, compiled)
        elif kind in ("import_statement", "export_statement"):
            name = _string_value(source, node.child_by_field_name("source"))
            if name is not None:
                add_module(name, node)
        elif kind == "new_expression":
            constructor = node.child_by_field_name("constructor")
            name = _member_name(source, constructor)
            if name == "Function":
                compiled(node, -1)
            elif name == "Script" and _is_vm_module(source, _object_of(constructor)):
                compiled(node, 0)
            elif name == "Buffer":
                add(KIND_BUFFER, node)
        elif kind in ("member_expression", "subscript_expression"):
            name = _member_name(source, node)
            target = _object_text(source, node.child_by_field_name("object"))
            if name == "env" and target in _PROCESS_OBJECTS:
                add(KIND_ENV, node)
            elif name == "eval" and (kind == "subscript_expression" or target in _GLOBAL_OBJECTS):
                # Libraries have their own .eval methods (page.eval); a computed lookup of "eval"
                # or eval taken from the global object is the built-in.
                add(KIND_EVAL, node)
        elif kind == "identifier":
            name = _text(source, node)
            if name == "eval":
                add(KIND_EVAL, node)
            elif name.startswith("_0x"):
                add(KIND_MANGLED, node, name[:40])
        elif kind in ("string", "template_string"):
            _check_string(result, source, node, excerpts)
        stack.extend(reversed(node.children))


def _check_call(source: bytes, node: Node, add, add_module, compiled) -> None:
    function = node.child_by_field_name("function")
    if function is None:
        return
    name = _member_name(source, function)
    target = _object_of(function)
    target_text = _object_text(source, target)
    if function.type == "import" or name in _LOADERS:
        # require(), module.require(), process.mainModule.require(), Module._load(), import().
        if name != "_load" or target is not None:
            module = _first_string_argument(source, node)
            if module is not None:
                add_module(module, node)
    elif name == "Function" or (
        name == "constructor" and _member_name(source, target) == "constructor"
    ):
        # x.constructor.constructor(code) is the Function constructor reached without its name.
        compiled(node, -1)
    elif name in _VM_RUNNERS and _is_vm_module(source, target):
        compiled(node, 0, name)
    elif name in ("binding", "_linkedBinding") and target_text in _PROCESS_OBJECTS:
        module = _BINDING_MODULES.get(_first_string_argument(source, node) or "")
        if module:
            add(KIND_MODULE, node, module)
    elif target_text == "os" and name:
        add(KIND_OS_CALL, node, name)
    elif target_text == "Buffer" and name == "from":
        add(KIND_BUFFER, node)


def _check_string(result: FileAnalysis, source: bytes, node: Node, excerpts: _Excerpts) -> None:
    content = _string_content(source, node)
    row = node.start_point.row
    _check_text(result, content, row + 1, excerpts[row])


def _check_text(result: FileAnalysis, written: str, line: int, excerpt: str) -> None:
    """Checks on one string: escapes as written for hidden text, the decoded value for the rest."""
    if hides_text_in_escapes(written):
        result.add(KIND_BYTE_STRING, line, excerpt)
    value = decode_escapes(written) if "\\" in written else written
    if value == "base64":
        result.add(KIND_BASE64_LITERAL, line, excerpt)
    elif is_base64_payload(value):
        result.add(KIND_BASE64_STRING, line, excerpt)
    for address in public_ipv4_literals(value):
        result.add(KIND_IP, line, excerpt, address)
    for host in url_hosts(value):
        result.add(KIND_URL, line, excerpt, host)
    for path in sensitive_paths(value):
        result.add(KIND_SENSITIVE_PATH, line, excerpt, path)


# Regex pass, for files too large for a tree. It cannot tell code from comments.
_REQUIRE_RE = re.compile(
    r"""\b(?:require|import|_load)\s*\(\s*['"`]([^'"`\n]{1,214})['"`]"""
    r"""|\b(?:from|import)\s+['"]([^'"\n]{1,214})['"]"""
)
# What can follow an opening quote, up to the closing one. There is no length limit: a long string
# is exactly where an encoded payload sits. Possessive (*+), so a string is read only once.
_STRING_BODIES = {
    "'": re.compile(r"(?:[^'\\]|\\.)*+"),
    '"': re.compile(r'(?:[^"\\]|\\.)*+'),
    "`": re.compile(r"(?:[^`\\$]|\\.)*+"),
}
_QUOTE_RE = re.compile("['\"`]")
_REGEX_CHECKS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (KIND_ENV, re.compile(r"\bprocess\s*(?:\.\s*env\b|\[\s*['\"`]env['\"`]\s*\])")),
    (KIND_EVAL, re.compile(r"\beval\s*\(|\[\s*['\"`]eval['\"`]\s*\]")),
    (
        KIND_DYNAMIC_FUNCTION,
        re.compile(
            r"\bnew\s+Function\s*\(|\bvm\s*\.\s*runIn\w*Context\b|"
            r"\.\s*constructor\s*\.\s*constructor\s*\(|\[\s*['\"`]Function['\"`]\s*\]"
        ),
    ),
    (KIND_BUFFER, re.compile(r"\bBuffer\s*\.\s*from\s*\(|\bnew\s+Buffer\s*\(")),
    (KIND_MANGLED, re.compile(r"\b_0x[0-9a-fA-F]+")),
    (KIND_OS_CALL, re.compile(r"\bos\s*\.\s*[A-Za-z_]\w*\s*\(")),
)


def _string_literals(line: str) -> Iterator[str]:
    """The contents of the string literals on one line, found from left to right.

    A quote that is never closed is skipped. So is every quote of its kind up to where the search
    for the closing one ended: those are escaped, so a search from them would end in the same
    place, and repeating it for each would take quadratic time.
    """
    at = 0
    unclosed_until = dict.fromkeys(_STRING_BODIES, 0)
    while opening := _QUOTE_RE.search(line, at):
        quote, at = opening.group(), opening.end()
        if at <= unclosed_until[quote]:
            continue
        end = _STRING_BODIES[quote].match(line, at).end()
        if line[end : end + 1] == quote:
            yield line[at:end]
            at = end + 1
        else:
            unclosed_until[quote] = end


def _in_time(items: Iterable[T], deadline: Deadline) -> Iterator[T]:
    """The same items, until the deadline."""
    for index, item in enumerate(items):
        if index % _STEPS_PER_CHECK == 0:
            deadline.check()
        yield item


def _analyse_regex(result: FileAnalysis, source: str, deadline: Deadline) -> None:
    for row, line in enumerate(_in_time(source.splitlines(), deadline)):
        excerpt = line.strip()[:_EXCERPT_CHARS]
        for match in _in_time(_REQUIRE_RE.finditer(line), deadline):
            name = match.group(1) or match.group(2)
            if "${" in name:
                continue  # a template with substitutions is not a constant module name
            name = decode_escapes(name)
            result.add_specifier(name)
            if not is_relative_specifier(name):
                result.add(KIND_MODULE, row + 1, excerpt, normalise_module(name))
        for kind, pattern in _REGEX_CHECKS:
            if pattern.search(line):
                result.add(kind, row + 1, excerpt)
        for written in _in_time(_string_literals(line), deadline):
            _check_text(result, written, row + 1, excerpt)
        # Strings can span lines or be cut by a stray quote in a comment; the whole line is also
        # searched for addresses and paths, as a pattern pass cannot be sure where strings are.
        for address in public_ipv4_literals(line):
            result.add(KIND_IP, row + 1, excerpt, address)
        for host in url_hosts(line):
            result.add(KIND_URL, row + 1, excerpt, host)
        for found in sensitive_paths(line):
            result.add(KIND_SENSITIVE_PATH, row + 1, excerpt, found)
