"""Find behaviour in JavaScript source with a syntax tree, so comments never count as code.

tree-sitter is error tolerant: a file with syntax errors still gives a tree. Such a tree can take
code for a string or a comment, so the file gets a regex pass over its text as well, and
``had_errors`` is set. The walk is iterative because minified or hostile code can nest far
deeper than Python's recursion limit. Files over the per-file size cap, and files tree-sitter
cannot handle at all, get only the regex pass, which can also match text inside comments; the
result says which method was used.

Names and strings are compared after decoding JavaScript escapes, because ``'child\\x5fprocess'``
is the string child_process and ``r\\u0065quire`` is the name require: comparing the text as
written would let one escape hide a module, a path or an address. Calls are recognised however the
function is reached (``eval``, ``globalThis.eval``, ``globalThis['eval']``), since obfuscators
reach functions indirectly.

At the deadline of the scan the analysis of a file stops and gives what it has found so far.

Observations keep their line number and a short excerpt of the source line. The source is
untrusted text; it is never evaluated.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from contextlib import suppress
from dataclasses import dataclass, field

import tree_sitter_javascript
from tree_sitter import Language, Node

from ..deadline import NO_DEADLINE, Deadline, OutOfTime
from .attack_signs import SIGN_CAPABILITIES, attack_signs
from .patterns import (
    download_commands,
    is_base64_payload,
    public_ipv4_literals,
    sensitive_paths,
    url_hosts,
)
from .schema import (
    BASE64_MODULES,
    CRYPTO_MODULES,
    FILE_SYSTEM_MODULES,
    KIND_BASE64_LITERAL,
    KIND_BASE64_STRING,
    KIND_BUFFER,
    KIND_BYTE_STRING,
    KIND_DYNAMIC_FUNCTION,
    KIND_DYNAMIC_NAME,
    KIND_ENV,
    KIND_EVAL,
    KIND_IP,
    KIND_MANGLED,
    KIND_MODULE,
    KIND_OS_CALL,
    KIND_RECEIVED_CODE,
    KIND_REMOTE_COMMAND,
    KIND_SENSITIVE_PATH,
    KIND_SOCKET_SHELL,
    KIND_URL,
    NETWORK_MODULES,
    PROCESS_MODULES,
    Capability,
    Observation,
)
from .syntax_tree import (
    EXCERPT_CHARS,
    STEPS_PER_CHECK,
    Excerpts,
    SourceParser,
    in_time,
    node_text,
)
from .urls import data_url_code, is_data_url

# Enough to show and count a behaviour without storing every string of a minified bundle.
MAX_OBSERVATIONS_PER_KIND = 5
MAX_OBSERVATIONS_PER_FILE = 200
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
    KIND_DYNAMIC_NAME: Capability.DYNAMIC_NAME,
    KIND_REMOTE_COMMAND: Capability.REMOTE_CODE,
    KIND_RECEIVED_CODE: Capability.RECEIVED_CODE,
    KIND_SOCKET_SHELL: Capability.REMOTE_SHELL,
    **SIGN_CAPABILITIES,
}
_STARTS_PROGRAM = frozenset({"exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync"})
_SOCKET_MODULES = frozenset({"net", "tls"})
_SHELL_RE = re.compile(
    r"(?:/(?:usr/)?bin/)?(?:ba|z|da)?sh|(?:cmd|powershell)(?:\.exe)?", re.IGNORECASE
)
# Where the answers of the usual HTTP clients have their content.
_CONTENT_NAMES = frozenset({"data", "body", "text", "responseText"})
_READS_CONTENT = frozenset({"text", "json"})
_MAX_LINKS = 8  # of an expression such as r.data.cookie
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
# More than the names of the objects that are looked for have, such as globalThis.process.
_MAX_OBJECT_PARTS = 4
_LOADERS = frozenset({"require", "_load", "getBuiltinModule"})
_FORKS = "child_process"  # the module whose fork() runs a file
# Loading one of these gives the object that code otherwise reaches by this name.
_OBJECT_MODULES = frozenset({"process", "os", "vm"})
# In a call, these can hardly be anything but the name of a module, whatever the function that
# gets it is called: bundlers and obfuscators rename require.
_ONLY_MODULE_NAMES = frozenset({"child_process", "node:child_process"})
_FUNCTION_LITERALS = frozenset({"arrow_function", "function_expression", "generator_function"})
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
# "$", a digit, a letter or "_" written as an escape, which no name needs.
_ASCII_CODE = "(?:24|3[0-9]|4[1-9A-Fa-f]|5[0-9AaFf]|6[1-9A-Fa-f]|7[0-9Aa])"
_ESCAPED_ASCII_RE = re.compile(rf"\\u(?:00{_ASCII_CODE}|\{{0{{0,6}}{_ASCII_CODE}\}})")

_LONE_CARRIAGE_RETURN_RE = re.compile(r"\r(?!\n)")
# What JavaScript takes for a space and the parser does not take for one everywhere.
_ODD_SPACES = dict.fromkeys(
    [0x0, 0xB, 0xC, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x202F, 0x205F, 0x3000, 0xFEFF], " "
)
# A comment without another "/*" in it. With that, a search from each of many unclosed comments
# would go through all the rest, which takes hours for a megabyte.
_COMMENT = r"/\*(?:[^*/]|\*(?!/)|/(?!\*))*+\*/"
# What can stand between a value and an operator such as "/": also "++" and "--".
_SPACES_AND_COMMENTS_RE = re.compile(
    rb"(?:\s++|\xe2\x80[\xa8\xa9]|//(?:(?!\xe2\x80[\xa8\xa9])[^\n])*+|"
    + _COMMENT.encode()
    + rb"|\+\+|--)*+"
)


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


_PARSER = SourceParser(Language(tree_sitter_javascript.language()))


@dataclass(slots=True)
class FileAnalysis:
    path: str
    method: str  # "ast" or "regex"
    had_errors: bool = False  # the tree may take code for something else
    observations: list[Observation] = field(default_factory=list)
    relative_requires: list[str] = field(default_factory=list)  # "./x", "../y", "."
    package_requires: list[str] = field(default_factory=list)  # "name", "@scope/name/sub"
    worker_files: list[str] = field(default_factory=list)  # "./x", run by a worker thread
    names_shell: bool = False  # a string is the name of a shell, and nothing else
    _counts: dict[str, int] = field(default_factory=dict)
    _seen_specifiers: set[str] = field(default_factory=set)

    @property
    def uncertain(self) -> bool:
        """Whether some of the file got nothing better than the regex pass."""
        return self.had_errors or self.method == "regex"

    def add(self, kind: str, line: int, excerpt: str, detail: str = "") -> None:
        # Each module name matters (http and child_process are different findings), and so does
        # what loads a name, as "fork" may turn out to mean something else; for the other kinds a
        # few examples per file are enough, however many values a file holds.
        key = f"{kind}\0{detail}" if kind in (KIND_MODULE, KIND_DYNAMIC_NAME) else kind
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
        # Other libraries have a fork() too, such as redux-saga.
        if not any(o.kind == KIND_MODULE and o.detail == _FORKS for o in self.observations):
            self.observations = [
                o for o in self.observations if (o.kind, o.detail) != (KIND_DYNAMIC_NAME, "fork")
            ]
        # Giving a program its input is ordinary, unless it is a shell and the input comes from a
        # socket.
        loads_socket = any(
            o.kind == KIND_MODULE and o.detail in _SOCKET_MODULES for o in self.observations
        )
        if not (loads_socket and self.names_shell):
            self.observations = [o for o in self.observations if o.kind != KIND_SOCKET_SHELL]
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
                if result.had_errors:
                    _add_regex_pass(result, source, deadline)
            return result.finish()
        except (RecursionError, MemoryError, ValueError):
            pass
    result = FileAnalysis(path, "regex")
    with suppress(OutOfTime):
        _analyse_regex(result, source, deadline)
    return result.finish()


def _add_regex_pass(result: FileAnalysis, source: str, deadline: Deadline) -> None:
    """Add what the text shows and the tree does not."""
    found = FileAnalysis(result.path, "regex")
    try:
        _analyse_regex(found, source, deadline)
    finally:
        known = {(o.kind, o.line, o.detail) for o in result.observations}
        for o in found.observations:
            if (o.kind, o.line, o.detail) not in known:
                result.add(o.kind, o.line, o.excerpt, o.detail)
        for specifier in [*found.relative_requires, *found.package_requires]:
            result.add_specifier(specifier)


def _as_node_reads(source: str) -> str:
    """The source, respelled where the parser would take code for a comment and Node would not.

    The parser ends a first line such as "#!/usr/bin/env node", and a comment that starts with
    "<!--" or "-->", only at a line feed, where JavaScript also ends them at a carriage return. It
    stops at a zero byte inside a comment, and it does not know every space of JavaScript.
    """
    if source.startswith("#!"):
        source = "//" + source[2:]
    return _LONE_CARRIAGE_RETURN_RE.sub("\n", source.translate(_ODD_SPACES))


_AMBIGUOUS = frozenset({"<", "await", "yield", "regex_flags"})


def _is_ambiguous(source: bytes, node: Node) -> bool:
    """Whether Node can read what follows ``node`` in another way than the parser does.

    "<!--" starts a comment in a script, even after a value, where the parser sees operators.
    "await" and "yield" can be ordinary names in a script; "/" then divides and "<" compares, where
    the parser sees a regular expression or an element. Either way a backtick or a slash decides
    which part of the file is code. And the parser takes a word for the flags of a regular
    expression even with a comment between them. Published packages have no use for any of this.
    """
    if node.type == "<":
        return source.startswith(b"<!--", node.start_byte)
    if node.type == "regex_flags":
        before = node.prev_sibling
        return before is not None and before.type == "comment"
    following = _SPACES_AND_COMMENTS_RE.match(source, node.end_byte).end()
    return source[following : following + 1] in (b"/", b"<")


def _name(source: bytes, node: Node | None) -> str:
    """The name an identifier stands for: ``r\\u0065quire`` is "require"."""
    text = node_text(source, node)
    return decode_escapes(text) if "\\" in text else text


def _operands(node: Node) -> list[Node]:
    """The named children of ``node``, comments left out."""
    return [c for c in node.children if c.is_named and c.type != "comment"]


def _string_content(source: bytes, node: Node) -> str:
    """Literal text of a string or template, escapes as written, substitutions left out."""
    return "".join(
        node_text(source, c)
        for c in node.children
        if c.type in ("string_fragment", "escape_sequence")
    )


def _string_value(source: bytes, node: Node | None) -> str | None:
    """The string an expression evaluates to, or None if it is not a constant one.

    A template literal without substitutions is a constant too, and so is ``'child_' + 'process'``.
    """
    parts = []  # from the last to the first
    pending = [node]
    while pending:
        node = _unwrap(pending.pop())
        if node is None:
            return None
        if node.type == "binary_expression":
            if node_text(source, node.child_by_field_name("operator")) != "+":
                return None
            pending += [node.child_by_field_name("left"), node.child_by_field_name("right")]
            continue
        value = _literal_value(source, node)
        if value is None:
            return None
        parts.append(value)
    return "".join(reversed(parts))


def _literal_value(source: bytes, node: Node) -> str | None:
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
            parts.append(_unescape(node_text(source, child)))
    return "".join(parts)


def _string_arguments(source: bytes, call: Node) -> list[str | None]:
    """Each argument's value if it is a constant string, else None."""
    arguments = call.child_by_field_name("arguments")
    if arguments is None:
        return []
    return [_string_value(source, c) for c in _operands(arguments)]


def _first_argument(call: Node) -> Node | None:
    arguments = call.child_by_field_name("arguments")
    operands = _operands(arguments) if arguments is not None else []
    return operands[0] if operands else None


def _unwrap(node: Node | None) -> Node | None:
    """``(x)``, ``(0, x)`` and ``(y = x)`` evaluate to ``x``."""
    while node is not None:
        if node.type in ("parenthesized_expression", "sequence_expression"):
            inner = _operands(node)
            node = inner[-1] if inner else None
        elif node.type == "assignment_expression":
            node = node.child_by_field_name("right")
        else:
            break
    return node


def _member_name(source: bytes, node: Node | None) -> str | None:
    """The name a callee or constructor reaches: ``f``, ``a.f`` and ``a['f']`` all give "f"."""
    node = _unwrap(node)
    if node is None:
        return None
    if node.type == "identifier":
        return _name(source, node)
    if node.type == "member_expression":
        return _name(source, node.child_by_field_name("property"))
    if node.type == "subscript_expression":
        return _string_value(source, node.child_by_field_name("index"))
    return None


def _object_of(node: Node | None) -> Node | None:
    node = _unwrap(node)
    if node is not None and node.type in ("member_expression", "subscript_expression"):
        return node.child_by_field_name("object")
    return None


def _object_name(source: bytes, node: Node | None) -> str:
    """The name of a well-known object, however the code spells it, or "".

    ``globalThis.process``, ``global['process']`` and ``require('process')`` are all "process".
    Every link of a chain such as ``a.b.c`` has the whole chain before it as its object, so only
    the last few links of one are looked at.
    """
    names: list[str] = []
    for _ in range(_MAX_OBJECT_PARTS):
        node = _unwrap(node)
        if node is None:
            return ""
        if node.type in ("member_expression", "subscript_expression"):
            names.append(_member_name(source, node) or "")
            node = node.child_by_field_name("object")
            continue
        if node.type == "identifier":
            names.append(_name(source, node))
        elif node.type == "call_expression" and _is_loader(source, _unwrap(_callee(node))):
            module = _string_value(source, _first_argument(node)) or ""
            names.append(module.removeprefix("node:"))
            if names[-1] not in _OBJECT_MODULES:
                return ""
        else:
            return ""
        while len(names) > 1 and names[-1] in _GLOBAL_OBJECTS:
            names.pop()
        return ".".join(reversed(names))
    return ""


def _callee(call: Node) -> Node | None:
    return call.child_by_field_name("function")


def _is_loader(source: bytes, function: Node | None) -> bool:
    """Whether calling ``function`` with a name loads the module of that name.

    require(), module.require(), process.mainModule.require(), Module._load(), import(),
    process.getBuiltinModule() and createRequire(...)().
    """
    if function is None:
        return False
    if function.type == "import":
        return True
    if function.type == "call_expression":
        return _member_name(source, _callee(function)) == "createRequire"
    name = _member_name(source, function)
    return name in _LOADERS and (name != "_load" or _object_of(function) is not None)


def _loader_name(source: bytes, function: Node) -> str:
    return "import" if function.type == "import" else _member_name(source, function) or "require"


def _resolves(source: bytes, call: Node) -> bool:
    """``require.resolve('x')``, the path of what ``require('x')`` loads."""
    function = _unwrap(_callee(call))
    return (
        _member_name(source, function) == "resolve"
        and _object_name(source, _object_of(function)) == "require"
    )


def _is_received(source: bytes, node: Node | None) -> bool:
    """Whether an expression is a part of some data, such as ``r.data.x`` or ``await r.text()``."""
    for _ in range(_MAX_LINKS):
        node = _unwrap(node)
        if node is not None and node.type == "await_expression":
            node = next(iter(_operands(node)), None)
            continue
        if node is None:
            return False
        if node.type == "call_expression":
            function = _unwrap(_callee(node))
            name, node = _member_name(source, function), _object_of(function)
            if name in _READS_CONTENT and node is not None:
                return True
            if name == "parse" and _object_name(source, node) == "JSON":
                return True
        elif node.type in ("member_expression", "subscript_expression"):
            if _member_name(source, node) in _CONTENT_NAMES:
                return True
            node = _object_of(node)
        else:
            return False
    return False


def _last_argument(call: Node) -> Node | None:
    arguments = call.child_by_field_name("arguments")
    operands = _operands(arguments) if arguments is not None else []
    return operands[-1] if operands else None


def _runs_eval(source: bytes, name: str | None, function: Node) -> bool:
    of = _object_of(function)
    return name == "eval" and (of is None or _object_name(source, of) in _GLOBAL_OBJECTS)


def _command_texts(source: bytes, call: Node) -> Iterator[str]:
    """The strings in the arguments of a call, and in lists among them."""
    arguments = call.child_by_field_name("arguments")
    for argument in _operands(arguments) if arguments is not None else ():
        for node in _operands(argument) if argument.type == "array" else (argument,):
            if node.type in ("string", "template_string"):
                yield decode_escapes(_string_content(source, node))


def _makes_functions(source: bytes, name: str | None, function: Node | None) -> bool:
    """Whether ``function`` is the Function constructor, by its name or reached without it.

    The constructor of a function is Function. For ``x.constructor`` nobody can tell what x is, and
    calling it is common, but only obfuscators look the word up as a string.
    """
    if name != "constructor":
        return name == "Function"
    function = _unwrap(function)
    made_by = _unwrap(_object_of(function))
    return (
        function.type == "subscript_expression"
        or _member_name(source, made_by) == "constructor"
        or (made_by is not None and made_by.type in _FUNCTION_LITERALS)
    )


def _analyse_tree(result: FileAnalysis, code: str, deadline: Deadline, depth: int = 0) -> None:
    code = _as_node_reads(code)
    source = code.encode("utf-8", "replace")
    root = _PARSER.parse(source, deadline).root_node
    result.had_errors = root.has_error
    excerpts = Excerpts(code)
    has_escapes = _ESCAPED_ASCII_RE.search(code) is not None

    def add(kind: str, node: Node, detail: str = "") -> None:
        row = node.start_point.row
        result.add(kind, row + 1, excerpts[row], detail)

    def add_module(name: str, node: Node) -> None:
        if is_data_url(name):
            in_place(node, data_url_code(name))
            return
        result.add_specifier(name)
        if not is_relative_specifier(name):
            add(KIND_MODULE, node, normalise_module(name))

    def in_place(node: Node, text: str | None, detail: str = "") -> None:
        """Code in a constant is analysed as part of the file, and reported if that fails."""
        if text is None or depth >= _MAX_CONSTANT_CODE_DEPTH:
            add(KIND_DYNAMIC_FUNCTION, node, detail)
            return
        inner = FileAnalysis(result.path, "ast")
        _analyse_tree(inner, text, deadline, depth + 1)
        inner.finish()
        if inner.had_errors:
            add(KIND_DYNAMIC_FUNCTION, node, detail)
        row = node.start_point.row
        for o in inner.observations:
            result.add(o.kind, row + 1, excerpts[row], o.detail)
        for specifier in [*inner.relative_requires, *inner.package_requires]:
            result.add_specifier(specifier)

    def compiled(node: Node, code_index: int, detail: str = "") -> None:
        """Code built from strings: analysed in place if constant, else reported as dynamic."""
        arguments = _string_arguments(source, node)
        text = arguments[code_index] if arguments else ""
        before = arguments[:code_index]
        if text is None or None in before:
            add(KIND_DYNAMIC_FUNCTION, node, detail)
            return
        # Put together as Function does it, because a default value of a parameter is code too.
        # A script has no parameters; a "return" in it would be an error at run time.
        parameters = ",".join(name for name in before if name)
        in_place(node, f"(function ({parameters}\n) {{\n{text}\n}})", detail)

    def add_unknown(call: Node, name: Node | None, loader: str) -> None:
        """A name that the code puts together, so that nobody can tell what is loaded."""
        if name is not None and name.type != "number":  # bundlers number their modules
            add(KIND_DYNAMIC_NAME, call, loader)

    def add_worker(node: Node) -> None:
        """new Worker('./x.js') runs a file, and new Worker(code, { eval: true }) a string."""
        given = _unwrap(_first_argument(node))
        if given is not None and given.type == "new_expression":  # new URL('./x.js', base)
            given = _first_argument(given)
        value = _string_value(source, given)
        if value is None:
            add_unknown(node, given, "Worker")
            return
        if is_data_url(value):
            in_place(node, data_url_code(value))
        elif is_relative_specifier(value):
            result.worker_files.append(value)
        else:
            in_place(node, value)

    stack = [root]
    visited = 0
    while stack:
        node = stack.pop()
        visited += 1
        if visited % STEPS_PER_CHECK == 0:
            deadline.check()
        kind = node.type
        if kind in _AMBIGUOUS and _is_ambiguous(source, node):
            result.had_errors = True
        if has_escapes and kind.endswith("identifier"):
            written = node_text(source, node)
            if _ESCAPED_ASCII_RE.search(written):
                add(KIND_MANGLED, node, decode_escapes(written)[:40])
        if kind == "call_expression":
            _check_call(source, node, add, add_module, add_unknown, compiled)
            _check_what_runs(source, node, add)
        elif kind in ("import_statement", "export_statement"):
            name = _string_value(source, node.child_by_field_name("source"))
            if name is not None:
                add_module(name, node)
        elif kind == "new_expression":
            constructor = node.child_by_field_name("constructor")
            name = _member_name(source, constructor)
            if _makes_functions(source, name, constructor):
                compiled(node, -1)
                if _is_received(source, _last_argument(node)):
                    add(KIND_RECEIVED_CODE, node, "Function")
            elif name == "Script" and _object_name(source, _object_of(constructor)) == "vm":
                compiled(node, 0)
            elif name == "Buffer":
                add(KIND_BUFFER, node)
            elif name == "Worker":
                add_worker(node)
            else:
                _check_arguments(source, node, add_module)
        elif kind in ("member_expression", "subscript_expression"):
            name = _member_name(source, node)
            if name == "env" and _object_name(source, _object_of(node)) == "process":
                add(KIND_ENV, node)
            elif name == "eval" and (
                # Libraries have their own .eval methods (page.eval); a computed lookup of "eval"
                # or eval taken from the global object is the built-in.
                kind == "subscript_expression"
                or _object_name(source, _object_of(node)) in _GLOBAL_OBJECTS
            ):
                add(KIND_EVAL, node)
        elif kind == "identifier":
            name = _name(source, node) if has_escapes else node_text(source, node)
            if name == "eval":
                add(KIND_EVAL, node)
            elif name.startswith("_0x"):
                add(KIND_MANGLED, node, name[:40])
        elif kind in ("string", "template_string"):
            _check_string(result, source, node, excerpts)
        stack.extend(reversed(node.children))


def _check_call(source: bytes, node: Node, add, add_module, add_unknown, compiled) -> None:
    function = _unwrap(_callee(node))
    if function is None:
        return
    if _is_loader(source, function):
        given = _unwrap(_first_argument(node))
        if given is not None and given.type == "call_expression" and _resolves(source, given):
            given = _first_argument(given)
        module = _string_value(source, given)
        if module is not None:
            add_module(module, node)
            return
        loader = _loader_name(source, function)
        # Other libraries have a private method of that name.
        if loader != "_load" or _object_of(function).type != "this":
            add_unknown(node, given, loader)
    name = _member_name(source, function)
    if name == "fork" and _string_value(source, _first_argument(node)) is None:
        add_unknown(node, _first_argument(node), name)
    target = _object_name(source, _object_of(function))
    if _makes_functions(source, name, function):
        compiled(node, -1)
    elif name in _VM_RUNNERS and target == "vm":
        compiled(node, 0, name)
    elif name in ("binding", "_linkedBinding") and target == "process":
        module = _BINDING_MODULES.get(_string_value(source, _first_argument(node)) or "")
        if module:
            add(KIND_MODULE, node, module)
    elif target == "os" and name:
        add(KIND_OS_CALL, node, name)
    elif target == "Buffer" and name == "from":
        add(KIND_BUFFER, node)
    else:
        _check_arguments(source, node, add_module)


def _check_what_runs(source: bytes, node: Node, add) -> None:
    """Calls that run something from another computer."""
    function = _unwrap(_callee(node))
    name = _member_name(source, function)
    if name is None:
        return
    if _runs_eval(source, name, function) or _makes_functions(source, name, function):
        if _is_received(source, _last_argument(node)):
            add(KIND_RECEIVED_CODE, node, name)
    elif name in _STARTS_PROGRAM:
        if any(map(download_commands, _command_texts(source, node))):
            add(KIND_REMOTE_COMMAND, node, name)
    elif name == "pipe" and _member_name(source, _first_argument(node)) == "stdin":
        add(KIND_SOCKET_SHELL, node)


def _check_arguments(source: bytes, call: Node, add_module) -> None:
    """Find a loader under another name, such as ``r('child_process')``.

    Only the first and the last argument can be the name, also of ``r.call(null, 'child_process')``.
    """
    arguments = call.child_by_field_name("arguments")
    if arguments is None or arguments.named_child_count == 0:
        return
    given = _operands(arguments)
    for node in {n.id: n for n in (*given[:1], *given[-1:])}.values():
        for wrapper in ("spread_element", "array"):
            if node is not None and node.type == wrapper:
                node = next(iter(_operands(node)), None)
        value = _string_value(source, node)
        if value in _ONLY_MODULE_NAMES:
            add_module(value, call)


def _check_string(result: FileAnalysis, source: bytes, node: Node, excerpts: Excerpts) -> None:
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
    for kind, detail in attack_signs(value):
        result.add(kind, line, excerpt, detail)
    if _SHELL_RE.fullmatch(value):
        result.names_shell = True


# Regex pass, for files too large for a tree. It cannot tell code from comments.
_REQUIRE_RE = re.compile(
    r"""\b(?:require|import|_load|getBuiltinModule)\s*(?:\?\.\s*)?"""
    rf"""\((?:\s|{_COMMENT})*+['"`]([^'"`\n]++)['"`]"""
    r"""|\b(?:from|import)\s*['"]([^'"\n]++)['"]"""
)
# The same with a name that is not a constant. A definition, function require(x), is no call.
_UNKNOWN_NAME_RE = re.compile(
    r"(?<!function )\b(require|import|(?<!this\.)_load|getBuiltinModule|fork|new\s+Worker)"
    r"\s*(?:\?\.\s*)?"
    rf"""\((?:\s|{_COMMENT})*+(?!(?:(?:new\s+URL|require\s*\.\s*resolve)\s*\(\s*)?['"`]|[)\d])"""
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
            r"\.\s*constructor\s*\.\s*constructor\s*\(|"
            r"\[\s*['\"`]Function['\"`]\s*\]\s*\(|"
            r"\b(?:globalThis|global|window|self)\s*\[\s*['\"`]Function['\"`]\s*\]"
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


def _analyse_regex(result: FileAnalysis, source: str, deadline: Deadline) -> None:
    for row, line in enumerate(in_time(_as_node_reads(source).split("\n"), deadline)):
        excerpt = line.strip()[:EXCERPT_CHARS]
        # Escaped letters are decoded for the names only: in strings, they are evidence.
        code = _ESCAPED_ASCII_RE.sub(lambda m: _unescape(m.group()), line)
        for match in in_time(_REQUIRE_RE.finditer(code), deadline):
            name = match.group(1) or match.group(2)
            if "${" in name:  # not a constant
                loader = re.split(r"[^\w]", match.group(), maxsplit=1)[0]
                result.add(KIND_DYNAMIC_NAME, row + 1, excerpt, loader)
                continue
            name = decode_escapes(name)
            if is_data_url(name):
                result.add(KIND_DYNAMIC_FUNCTION, row + 1, excerpt)
                continue
            result.add_specifier(name)
            if not is_relative_specifier(name):
                result.add(KIND_MODULE, row + 1, excerpt, normalise_module(name))
        for match in in_time(_UNKNOWN_NAME_RE.finditer(code), deadline):
            result.add(KIND_DYNAMIC_NAME, row + 1, excerpt, match.group(1).split()[-1])
        for kind, pattern in _REGEX_CHECKS:
            if pattern.search(code):
                result.add(kind, row + 1, excerpt)
        for written in in_time(_string_literals(line), deadline):
            _check_text(result, written, row + 1, excerpt)
        # Strings can span lines or be cut by a stray quote in a comment; the whole line is also
        # searched for addresses and paths, as a pattern pass cannot be sure where strings are.
        for address in public_ipv4_literals(line):
            result.add(KIND_IP, row + 1, excerpt, address)
        for host in url_hosts(line):
            result.add(KIND_URL, row + 1, excerpt, host)
        for found in sensitive_paths(line):
            result.add(KIND_SENSITIVE_PATH, row + 1, excerpt, found)
