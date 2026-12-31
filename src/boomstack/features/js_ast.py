"""Find behaviour in JavaScript and TypeScript source with a syntax tree, so that comments never
count as code.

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

Types are walked like code. Skipping them would be quieter, but then whatever the parser takes for a
type and the runtime does not would be hidden.

The module loader, the constructor of functions and Bun's own object can be given other names. In
one file these are followed where the name is given. Where one is handed on instead, to a function
or into a list, nobody can tell what becomes of it, and that is reported by itself.

Bun has functions of its own that Node lacks, and it lets a comment choose the function that JSX
calls and the module it comes from. Both only count in a scan for Bun.

At the deadline of the scan the analysis of a file stops and gives what it has found so far.

Observations keep their line number and a short excerpt of the source line. The source is
untrusted text; it is never evaluated.
"""

from __future__ import annotations

import base64
import posixpath
import re
import shlex
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping, Set
from contextlib import suppress
from dataclasses import dataclass, field, replace

import tree_sitter_javascript
import tree_sitter_typescript
from tree_sitter import Language, Node

from ..deadline import NO_DEADLINE, Deadline, OutOfTime
from .attack_signs import SIGN_CAPABILITIES, attack_signs
from .known_places import KEYCHAIN, PLACE_CAPABILITIES, SECRET_VARIABLES, known_places
from .patterns import (
    download_commands,
    has_fetch_command,
    has_send_command,
    is_base64_payload,
    lists_variables,
    public_ipv4_literals,
    sensitive_paths,
    url_hosts,
)
from .schema import (
    BASE64_MODULES,
    CRYPTO_MODULES,
    FILE_SYSTEM_MODULES,
    KIND_ALL_VARIABLES,
    KIND_BASE64_LITERAL,
    KIND_BASE64_STRING,
    KIND_BUFFER,
    KIND_BYTE_STRING,
    KIND_CREDENTIALS,
    KIND_DYNAMIC_FUNCTION,
    KIND_DYNAMIC_NAME,
    KIND_ENV,
    KIND_EVAL,
    KIND_IP,
    KIND_MANGLED,
    KIND_MODULE,
    KIND_NETWORK_CALL,
    KIND_OS_CALL,
    KIND_RECEIVED_CODE,
    KIND_REMOTE_COMMAND,
    KIND_SECRET_VARIABLE,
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
    KIND_NETWORK_CALL: Capability.NETWORK,
    KIND_SECRET_VARIABLE: Capability.SECRET_VARIABLE,
    KIND_ALL_VARIABLES: Capability.ALL_VARIABLES,
    **SIGN_CAPABILITIES,
    **PLACE_CAPABILITIES,
}
# A few examples of each of these: which module, name, place or variable it is matters.
_KINDS_BY_DETAIL = frozenset(
    {KIND_MODULE, KIND_DYNAMIC_NAME, KIND_SECRET_VARIABLE, *PLACE_CAPABILITIES}
)
# Besides those that a published feature is defined by.
_MORE_NETWORK_MODULES = frozenset(
    {"needle", "superagent", "ky", "cross-fetch", "isomorphic-fetch", "node-fetch-native"}
    | {"ofetch", "phin", "bent", "wretch", "gaxios", "unirest", "urllib", "simple-get"}
    | {"follow-redirects", "request-promise", "request-promise-native", "make-fetch-happen"}
    | {"npm-registry-fetch", "socket.io-client", "mqtt", "ssh2", "ssh2-sftp-client"}
    | {"basic-ftp", "ftp", "octokit", "@octokit/core", "@octokit/rest", "@slack/web-api"}
    | {"telegraf", "node-telegram-bot-api", "discord.js", "googleapis"}
)
_STARTS_PROGRAM = frozenset({"exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync"})
_STARTS_IN_BUN = _STARTS_PROGRAM | {"$"}  # $`command` is a shell
_SOCKET_MODULES = frozenset({"net", "tls"})
_OUTPUTS = ("stdout", "stderr")
# Code that can make the "output" of an object something else than that of a program on this
# computer: it is given a value, or a program is named that passes on what another computer sends.
_OTHER_OUTPUT_RE = re.compile(
    rb"""\bstd(?:out|err)(?:["'`]\s*+\]?+)?+\s*+(?:=(?![=>])|:\s*+(?:\w|\$(?!\{)))"""
    rb"""|["'`/\\](?:nc|ncat|netcat|socat|telnet|openssl|curl|wget|ssh)(?:\.exe)?["'`\s]"""
)
_MAX_STATEMENTS_BACK = 5  # looked at for the constant that a call uses
# Libraries for cryptography name a constant after its value, as in "_0x71n = BigInt(0x71)". Tools
# that hide names write nothing but hexadecimal digits after the "_0x".
_BIG_NUMBER_RE = re.compile(r"_0x[0-9a-fA-F]++n")
_SHELL_RE = re.compile(
    r"(?:/(?:usr/)?bin/)?(?:ba|z|da)?sh|(?:cmd|powershell)(?:\.exe)?", re.IGNORECASE
)
# What talks to other computers without a module. Browsers had it first, Node and Bun have it too.
_NETWORK_CLASSES = frozenset({"XMLHttpRequest", "WebSocket", "EventSource"})
_NETWORK_PARTS = _NETWORK_CLASSES | {"fetch", "sendBeacon"}
_JOINS_PATHS = frozenset({"join", "resolve"})  # in minified code, functions can have any name
# What makes text of all that it is given or sends it, goes through all of it, and gives it back.
_GATHERS = frozenset(
    {"stringify", "inspect", "entries", "keys", "values", "dump", "encode", "fetch", "request"}
    | {"serialize", "ownKeys", "getOwnPropertyNames", "getOwnPropertyDescriptors"}
    | {"post", "put", "patch", "send", "URLSearchParams"}
)
# These only give the names, so the code has to read each of the variables as well.
_LISTS_NAMES = frozenset({"keys", "ownKeys", "getOwnPropertyNames", "for"})
# The second line has what compilers make of { ...object }.
_PASSES_ON = frozenset(
    {"assign", "fromEntries", "structuredClone"}
    | {"__assign", "_extends", "__spreadValues", "__spreadProps", "_objectSpread", "_object_spread"}
)
_HOLDS = frozenset(
    {"object", "pair", "array", "arguments", "spread_element", "parenthesized_expression"}
    | {"ternary_expression", "binary_expression", "await_expression", "sequence_expression"}
    | {"type_assertion"}  # "<T>x"
)
# Where a name is given a value. The last two are for a parameter or a part without one.
_GIVES_VALUE = frozenset(
    {"variable_declarator", "assignment_expression"}
    | {"assignment_pattern", "object_assignment_pattern"}
)
_NAME_TYPES = frozenset(
    {"identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"}
)
# Where the answers of the usual HTTP clients have their content.
_CONTENT_NAMES = frozenset({"data", "body", "text", "responseText"})
_READS_CONTENT = frozenset({"text", "json"})
_MAX_LINKS = 8  # of an expression such as r.data.cookie
# A node of the tree, and what is around that. None is outside the file.
_Around = tuple[Node, "_Around"] | None
# Methods of Node's vm module that compile and run a string. Only counted on the vm module itself:
# libraries define their own methods with these names (lodash has runInContext).
_VM_RUNNERS = frozenset({"runInThisContext", "runInNewContext", "runInContext", "compileFunction"})
# These say little by their name alone, so they only count in a file that loads the module they
# belong to: vm under any name, the debugger, which runs text for whoever asks it to, and the table
# of what runs a file by its name.
_WITH_MODULE: Mapping[str, str] = {
    **dict.fromkeys(_VM_RUNNERS | {"Script", "SourceTextModule"}, "vm"),
    **dict.fromkeys(("Runtime.evaluate", "Runtime.compileScript"), "inspector"),
    "_extensions": "module",
}
# The modules the features and plugins look at. The file-wide cap never hides the first sighting
# of one of these, or of any observation kind: only extra examples are dropped.
_NOTED_MODULES = (
    (NETWORK_MODULES | _MORE_NETWORK_MODULES | PROCESS_MODULES | FILE_SYSTEM_MODULES)
    | (CRYPTO_MODULES | BASE64_MODULES)
    | {"os", *_WITH_MODULE.values()}
)
# The same for names that are so common that they must be taken from the module itself: what changes
# how files are loaded, the console that runs what it reads, and the test runner, which runs files.
_PARTS_THAT_RUN: Mapping[str, frozenset[str]] = {
    "module": frozenset({"wrap", "wrapper", "register"}),
    "node:module": frozenset({"wrap", "wrapper", "register"}),
    "repl": frozenset({"start", "REPLServer"}),
    "node:repl": frozenset({"start", "REPLServer"}),
    "node:test": frozenset({"run"}),
}
_NAMES_OF_PARTS = frozenset().union(*_PARTS_THAT_RUN.values())
# Methods that start a program, or load a native library as if it was one. Unlike "exec" and
# "spawn", nothing else has these names, and no module has to be loaded for some of them.
_STARTERS = frozenset({"execve", "setupPrimary", "setupMaster"})
# What loads or compiles code and can be given another name, as in "import { Worker as W }".
_RENAMED = frozenset({"require", "getBuiltinModule", "createRequire", "Worker", "Function"})
_HANDS_ON_LOADER = frozenset({"require", "getBuiltinModule", "createRequire"})
# These choose the file that a name stands for.
_FINDS_FILES = frozenset({"_resolveFilename", "_findPath", "_pathCache", "runMain"})
# Most of a file, and nothing that is looked for.
_WITHOUT_PARTS = frozenset(
    {"property_identifier", "statement_identifier", "type_identifier", "predefined_type"}
    | {"string_fragment", "escape_sequence", "number", "comment", "this", "super"}
    | {"true", "false", "null", "undefined", "empty_statement"}
)
_TAKES_NAME = frozenset(
    {"shorthand_property_identifier_pattern", "pair_pattern", "import_specifier"}
)
_MEMBERS_THAT_RUN = (
    _STARTERS
    | _FINDS_FILES
    | {"dlopen", "_compile", "constructor", "extensions", "_extensions", "registerHooks"}
    | {"call", "apply", "bind"}
)
_GIVES_NAMES = frozenset(
    {"variable_declarator", "assignment_expression", "pair_pattern", "import_specifier"}
    | {"import_statement", "call_expression", "new_expression"}
    | {"function_declaration", "generator_function_declaration"}
    | {"formal_parameters", "arrow_function"}
)
_MODULE_MODULE = frozenset({"module", "node:module"})
_SCRIPT_ADDRESS_RE = re.compile(
    r"\s*data:(?:text|application)/(?:x-)?(?:java|type)script[^,]*,", re.IGNORECASE
)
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
_HAS_NETWORK_PARTS = _GLOBAL_OBJECTS | {"navigator"}
# More than the names of the objects that are looked for have, such as globalThis.process.
_MAX_OBJECT_PARTS = 4
# What the functions of Bun do, as the module of Node that does the same. An object that is loaded
# as a whole can start programs, so that is what it counts as.
_BUN_MODULES: Mapping[str, str] = {
    **dict.fromkeys(
        ("$", "spawn", "spawnSync", "Terminal", "openInEditor", "cron", "FFI"), "child_process"
    ),
    **dict.fromkeys(("connect", "listen", "redis", "RedisClient"), "net"),
    **dict.fromkeys(("sql", "SQL", "postgres"), "net"),
    "udpSocket": "dgram",
    "dns": "dns",
    **dict.fromkeys(("fetch", "serve", "s3", "S3Client", "FetchSession", "WebView"), "http"),
    **dict.fromkeys(("file", "write", "mmap"), "fs"),
    **dict.fromkeys(("gunzipSync", "inflateSync", "zstdDecompress", "zstdDecompressSync"), "zlib"),
}
_BUN_OBJECTS = frozenset({"Bun", "bun"})  # the global one, and the module
_BUN_NATIVE = "bun:ffi"  # calls native libraries, and compiles C to run it
# Where an object is only looked at, and where "Bun" is the name of something else.
_ONLY_LOOKS = frozenset(
    {"unary_expression", "expression_statement", "if_statement", "while_statement"}
    | {"do_statement", "for_statement", "switch_statement", "template_substitution"}
    | {"type_query", "nested_type_identifier", "import_specifier", "import_clause"}
    | {"namespace_import", "formal_parameters", "catch_clause", "array_pattern", "rest_pattern"}
    | {"switch_case"}
)
# The part of a node that gets a value, or is called.
_NAMED_PARTS = ("name", "left", "pattern", "parameter", "function", "constructor")
# Bun takes a file for what "with { type: ... }" says, whatever its name is. These are not run. The
# pattern allows nothing else next to the type, as a comment there could name another one.
_GIVEN_TYPE_RE = re.compile(r"\s*+(?:,|(?:with|assert)\b)")
_DATA_TYPE = (
    r"\s*+\{\s*+['\"]?type['\"]?\s*+:\s*+['\"](?:json[c5]?|toml|ya?ml|te?xt|file|css|html|sqlite|"
    r"base64|dataurl|bytes|md|wasm)['\"]\s*+,?\s*+\}"
)
_DATA_TYPE_RE = re.compile(
    rf"\s*+(?:(?:with|assert){_DATA_TYPE}"
    rf"|(?:,\s*+)?\{{\s*+(?:with|assert)\s*+:{_DATA_TYPE}\s*+,?\s*+\}})"
)
_JSX = frozenset({"jsx_element", "jsx_self_closing_element"})
_JSX_MODULES = ("", "/jsx-runtime", "/jsx-dev-runtime")  # of the package that gives the functions
_JSX_PRAGMA_RE = re.compile(r"@jsx(ImportSource|Frag|)[^\S\n]++([^\s*]++(?:\*(?!/)[^\s*]*+)*+)")
_LOADERS = frozenset({"require", "_load", "getBuiltinModule"})
HERE = "__dirname"
_FORKS = "child_process"  # the module whose fork() runs a file
# Loading one of these gives the object that code otherwise reaches by this name.
_OBJECT_MODULES = frozenset({"process", "os", "vm", "bun"})
# In a call, these can hardly be anything but the name of a module, whatever the function that
# gets it is called: bundlers and obfuscators rename require.
_ONLY_MODULE_NAMES = frozenset({"child_process", "node:child_process"})
_LITERALS = frozenset({"array", "string", "template_string", "regex", "number"})
_FUNCTION_LITERALS = frozenset({"arrow_function", "function_expression", "generator_function"})
# "a.b", which is a nested_identifier in the TypeScript declaration "import e = globalThis.eval".
_MEMBERS = frozenset({"member_expression", "subscript_expression", "nested_identifier"})
# Where parts of Bun's object are taken, besides by its name.
_BUN_PLACES = (
    _MEMBERS
    | {"pair_pattern", "import_statement", "export_statement", "variable_declarator"}
    | {"call_expression", "new_expression", "jsx_element", "jsx_self_closing_element"}
)
# Where it shows which parts of a module are taken.
_SHOWS_PARTS = _MEMBERS | {"variable_declarator"}
_OPERATIONS = frozenset({"await_expression", "binary_expression", "unary_expression"})
# "x as T", "x satisfies T", "x!" and "f<T>" are x and f at run time.
_TYPED = frozenset(
    {"as_expression", "satisfies_expression", "non_null_expression", "instantiation_expression"}
)
_CLASSES = frozenset({"class_declaration", "abstract_class_declaration", "class"})
_CLASS_NAME = "type_identifier"  # in TypeScript; in JavaScript it is like any other name
_FIELDS = frozenset({"field_definition", "public_field_definition"})  # the second in TypeScript
_DECLARATIONS = frozenset({"function_declaration", "generator_function_declaration"})
_FUNCTIONS = _FUNCTION_LITERALS | _DECLARATIONS | {"method_definition"}
# Where values get another name, or go somewhere else.
_MOVES_VALUES = (
    _FUNCTIONS
    | _GIVES_VALUE
    | _CLASSES
    | _FIELDS
    | {"call_expression", "new_expression", "for_in_statement", "catch_clause", "pair"}
    | {"return_statement", "yield_expression"}
)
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


JAVASCRIPT = SourceParser(Language(tree_sitter_javascript.language()))  # with JSX
TYPESCRIPT = SourceParser(Language(tree_sitter_typescript.language_typescript()))
TSX = SourceParser(Language(tree_sitter_typescript.language_tsx()))  # does not know "<T>x"
_GRAMMARS = {
    **dict.fromkeys((".js", ".cjs", ".mjs", ".jsx"), JAVASCRIPT),
    **dict.fromkeys((".ts", ".mts", ".cts"), TYPESCRIPT),
    ".tsx": TSX,
}


def _grammars_for(path: str, for_bun: bool) -> tuple[SourceParser, ...]:
    """The grammars for a file by its extension; the first one that fits is the right one.

    Without a known extension a file is JavaScript for Node and TypeScript for Bun. In a scan for
    Bun it can be run by either, as commands can ask for node. Code that is valid in both languages
    does the same in both.
    """
    known = _GRAMMARS.get(posixpath.splitext(path)[1].lower())
    if known:
        return (known,)
    return (JAVASCRIPT, TSX, TYPESCRIPT) if for_bun else (JAVASCRIPT,)


@dataclass(frozen=True, slots=True)
class Command:
    """A command that code starts, or a text of it that looks like one."""

    text: str  # ``HERE`` stands for the folder of the file
    line: int
    excerpt: str
    is_started: bool  # False if the text only looks like a command


@dataclass(slots=True)
class FileAnalysis:
    path: str
    method: str  # "ast" or "regex"
    had_errors: bool = False  # the tree may take code for something else
    invalid: bool = False  # by the rules of the grammar it was read with
    observations: list[Observation] = field(default_factory=list)
    relative_requires: list[str] = field(default_factory=list)  # "./x", "../y", "."
    package_requires: list[str] = field(default_factory=list)  # "name", "@scope/name/sub"
    worker_files: list[str] = field(default_factory=list)  # "./x", run by a worker thread
    run_as_code: set[str] = field(default_factory=set)  # specifiers, also of a ".json" file
    names_shell: bool = False  # a string is the name of a shell, and nothing else
    looks_up_variables: bool = False  # reads environment variables by names that change
    commands: list[Command] = field(default_factory=list)  # only if they were asked for
    has_more_commands: bool = False  # than were collected
    _counts: dict[str, int] = field(default_factory=dict)
    _seen_specifiers: set[str] = field(default_factory=set)
    # Kinds, lines and excerpts that only count together with a module, by the name of that.
    _with_module: dict[str, list[tuple[str, int, str]]] = field(default_factory=dict)
    _places: set[tuple[str, str, int]] = field(default_factory=set)

    @property
    def uncertain(self) -> bool:
        """Whether some of the file got nothing better than the regex pass."""
        return self.had_errors or self.method == "regex"

    def add(self, kind: str, line: int, excerpt: str, detail: str = "") -> None:
        # Each module name matters (http and child_process are different findings), and so does
        # what loads a name, as "fork" may turn out to mean something else; for the other kinds a
        # few examples per file are enough, however many values a file holds.
        key = f"{kind}\0{detail}" if kind in _KINDS_BY_DETAIL else kind
        count = self._counts.get(key, 0)
        self._counts[key] = count + 1
        if count >= MAX_OBSERVATIONS_PER_KIND:
            return
        if len(self.observations) >= MAX_OBSERVATIONS_PER_FILE and (
            count > 0 or (kind == KIND_MODULE and detail not in _NOTED_MODULES)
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

    def add_places(self, text: str, line: int, excerpt: str) -> None:
        for kind, what in known_places(text):
            if (kind, what, line) not in self._places:  # a path and its parts show the same
                self._places.add((kind, what, line))
                self.add(kind, line, excerpt, what)

    def add_with(
        self, module: str, line: int, excerpt: str, kind: str = KIND_DYNAMIC_FUNCTION
    ) -> None:
        """What only means something if the file turns out to load ``module``."""
        found = self._with_module.setdefault(module, [])
        if len(found) < MAX_OBSERVATIONS_PER_KIND:
            found.append((kind, line, excerpt))

    def finish(self) -> FileAnalysis:
        for o in [o for o in self.observations if o.kind == KIND_MODULE]:
            if o.detail in _MORE_NETWORK_MODULES:
                self.add(KIND_NETWORK_CALL, o.line, o.excerpt, o.detail)
        for module, found in self._with_module.items():
            if any(o.kind == KIND_MODULE and o.detail == module for o in self.observations):
                for kind, line, excerpt in found:
                    self.add(kind, line, excerpt, module)
        # The names of variables are also in texts about them.
        if not any(o.kind == KIND_ENV for o in self.observations):
            self.observations = [o for o in self.observations if o.kind != KIND_SECRET_VARIABLE]
        if not self.looks_up_variables:
            self.observations = [
                o
                for o in self.observations
                if not (o.kind == KIND_ALL_VARIABLES and o.detail in _LISTS_NAMES)
            ]
        loaded = {o.detail for o in self.observations if o.kind == KIND_MODULE}
        if loaded.isdisjoint(_START_FOR_OTHERS):  # regular expressions have an exec() as well
            self.commands = [replace(command, is_started=False) for command in self.commands]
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
    path: str,
    source: str,
    *,
    use_tree: bool = True,
    deadline: Deadline = NO_DEADLINE,
    for_bun: bool = False,
    with_commands: bool = False,
) -> FileAnalysis:
    """``with_commands`` also collects the commands that the code starts, for ``commands``."""
    if use_tree:
        read = []
        try:
            for grammar in _grammars_for(path, for_bun):
                result = FileAnalysis(path, "ast")
                read.append(result)
                with suppress(OutOfTime):  # what was found before is kept
                    _analyse_tree(
                        result, source, deadline, grammar, for_bun, with_commands=with_commands
                    )
                if deadline.expired or not result.invalid:
                    break
            else:
                result = read[0]
            if result.had_errors:
                with suppress(OutOfTime):
                    _add_regex_pass(result, source, deadline, for_bun)
            return result.finish()
        except (RecursionError, MemoryError, ValueError):
            pass
    result = FileAnalysis(path, "regex")
    with suppress(OutOfTime):
        _analyse_regex(result, source, deadline, for_bun)
    return result.finish()


def _add_regex_pass(result: FileAnalysis, source: str, deadline: Deadline, for_bun: bool) -> None:
    """Add what the text shows and the tree does not."""
    found = FileAnalysis(result.path, "regex")
    try:
        _analyse_regex(found, source, deadline, for_bun)
    finally:
        known = {(o.kind, o.line, o.detail) for o in result.observations}
        for o in found.observations:
            if (o.kind, o.line, o.detail) not in known:
                result.add(o.kind, o.line, o.excerpt, o.detail)
        for specifier in [*found.relative_requires, *found.package_requires]:
            result.add_specifier(specifier)
        result.run_as_code |= found.run_as_code
        for module, lines in found._with_module.items():
            for kind, line, excerpt in lines:
                result.add_with(module, line, excerpt, kind)


def _as_node_reads(source: str) -> str:
    """The source, respelled where the parser would take code for a comment and Node would not.

    The parser ends a first line such as "#!/usr/bin/env node", and a comment that starts with
    "<!--" or "-->", only at a line feed, where JavaScript also ends them at a carriage return. It
    stops at a zero byte inside a comment, and it does not know every space of JavaScript.
    """
    if source.startswith("#!"):
        source = "//" + source[2:]
    return _LONE_CARRIAGE_RETURN_RE.sub("\n", source.translate(_ODD_SPACES))


# In TypeScript these only are what the parser takes them for if one word is on the line of its
# neighbour: the first word of a declaration on that of the next, the others on that of the last.
_DECLARING = frozenset(
    {"abstract", "declare", "global", "interface", "module", "namespace", "type"}
)
_FOLLOWING = frozenset({"as", "satisfies", "!", "["})
_ON_ONE_LINE: Mapping[str, Set[str]] = {
    **dict.fromkeys(
        ("abstract_class_declaration", "ambient_declaration", "interface_declaration"), _DECLARING
    ),
    **dict.fromkeys(("internal_module", "module", "type_alias_declaration"), _DECLARING),
    **dict.fromkeys(("array_type", "as_expression", "lookup_type"), _FOLLOWING),
    **dict.fromkeys(("non_null_expression", "satisfies_expression"), _FOLLOWING),
}
_AMBIGUOUS = _ON_ONE_LINE.keys() | {"<", ">", ">>", ">>>", "await", "yield", "regex"}


def _is_ambiguous(source: bytes, node: Node) -> bool:
    """Whether Node can read what follows ``node`` in another way than the parser does.

    "<!--" starts a comment in a script, even after a value, where the parser sees operators.
    "await" and "yield" can be ordinary names in a script; "/" then divides and "<" compares, where
    the parser sees a regular expression or an element. Either way a backtick or a slash decides
    which part of the file is code. And the parser takes a word for the flags of a regular
    expression even with a comment between them. In TypeScript, "a<b>/c/d" divides, where the parser
    sees a comparison with a regular expression. And "interface" or "x as" at the end of a line is
    no type: what follows is code. Published packages have no use for any of this.
    """
    if node.type in _ON_ONE_LINE:
        return _is_split(node, _ON_ONE_LINE[node.type])
    if node.type == "<":
        return source.startswith(b"<!--", node.start_byte)
    if node.type == "regex":
        return any(c.type == "comment" for c in node.children)
    following = _SPACES_AND_COMMENTS_RE.match(source, node.end_byte).end()
    return source[following : following + 1] in ((b"/",) if ">" in node.type else (b"/", b"<"))


def _is_split(node: Node, words: Set[str]) -> bool:
    """Whether the line ends between one of ``words`` and the part of ``node`` it belongs to.

    Also within a comment, which the parser does not count as the end of a line.
    """
    parts = [c for c in node.children if c.type != "comment"]
    for index, part in enumerate(parts):
        if part.type in words and part.child_count == 0:
            pair = parts[index : index + 2] if words is _DECLARING else parts[index - 1 : index + 1]
            return len(pair) == 2 and pair[0].end_point.row != pair[1].start_point.row
    return False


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


def _given_on(node: Node) -> list[Node]:
    """The parts of ``node`` that can be its value, or that it holds."""
    if node.type == "ternary_expression":
        names = ("consequence", "alternative")
    elif node.type == "binary_expression":
        operator = node.child_by_field_name("operator")
        kind = operator.type if operator is not None else ""
        names = {"||": ("left", "right"), "??": ("left", "right"), "&&": ("right",)}.get(kind, ())
    else:
        return _operands(node)
    return [part for part in map(node.child_by_field_name, names) if part is not None]


def _unwrap(node: Node | None, assigned: list[int] | None = None) -> Node | None:
    """``(x)``, ``(0, x)`` and ``(y = x)`` evaluate to ``x``, and so does ``x`` with a type.

    What is assigned on the way is added to ``assigned``, by the number of its node.
    """
    while node is not None:
        if node.type in _TYPED:
            node = next(iter(_operands(node)), None)
        elif node.type in ("parenthesized_expression", "sequence_expression", "type_assertion"):
            inner = _operands(node)
            node = inner[-1] if inner else None
        elif node.type == "assignment_expression":
            node = node.child_by_field_name("right")
            if assigned is not None and node is not None:
                assigned.append(node.id)
        else:
            break
    return node


def _last_operand(node: Node | None) -> Node | None:
    """What a call or a "." after ``node`` applies to.

    The parser reads "a / b!(c)" as "(a / b)!(c)", but it is b that gets called.
    """
    if node is None or node.type != "non_null_expression":
        return node
    node = next(iter(_operands(node)), None)
    while node is not None and node.type in _OPERATIONS:
        node = next(reversed(_operands(node)), None)
    return node


def _member_name(source: bytes, node: Node | None) -> str | None:
    """The name a callee or constructor reaches: ``f``, ``a.f`` and ``a['f']`` all give "f"."""
    node = _unwrap(node)
    if node is None:
        return None
    if node.type == "identifier":
        return _name(source, node)
    if node.type in ("member_expression", "nested_identifier"):
        return _name(source, node.child_by_field_name("property"))
    if node.type == "subscript_expression":
        return _string_value(source, node.child_by_field_name("index"))
    return None


def _object_of(node: Node | None) -> Node | None:
    node = _unwrap(node)
    if node is not None and node.type in _MEMBERS:
        return _last_operand(node.child_by_field_name("object"))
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
        if node.type in _MEMBERS:
            names.append(_member_name(source, node) or "")
            node = _last_operand(node.child_by_field_name("object"))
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
    return _last_operand(call.child_by_field_name("function"))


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
    if name == "import":  # in a decorator the parser takes the word for a name
        return function.type == "identifier"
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
        elif node.type in _MEMBERS:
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
    if arguments is not None and arguments.type == "template_string":  # f`text`
        yield decode_escapes(_string_content(source, arguments))
        return
    for argument in _operands(arguments) if arguments is not None else ():
        for node in _operands(argument) if argument.type == "array" else (argument,):
            if node.type in ("string", "template_string"):
                yield decode_escapes(_string_content(source, node))


def _makes_functions(source: bytes, name: str | None, function: Node | None, made: bool) -> bool:
    """Whether ``function`` is the Function constructor, by its name or reached without it.

    The constructor of a function is Function. For ``x.constructor`` nobody can tell what x is, and
    calling it is how to make another object of the same class. But only obfuscators look the word
    up as a string, and what a class makes is hardly ever called right away (``made``).
    """
    if name != "constructor":
        return name == "Function"
    called = _unwrap(function)
    of = _unwrap(_object_of(called))
    return of is not None and (
        made
        or called.type == "subscript_expression"
        or _member_name(source, of) == "constructor"
        or _is_function(source, of)
    )


def _is_function(source: bytes, node: Node | None) -> bool:
    """Whether it is a function written down on the spot, or the prototype of one. There is no other
    way to the constructor of asynchronous functions, which has no name of its own."""
    node = _unwrap(node)
    if node is not None and node.type == "call_expression":
        if _member_name(source, _callee(node)) != "getPrototypeOf":
            return False
        node = _unwrap(_first_argument(node))
    if node is not None and node.type in _MEMBERS:  # [].at, "".at and (() => {}).call
        node = _unwrap(_object_of(node))
        return node is not None and node.type in _LITERALS | _FUNCTION_LITERALS
    return node is not None and node.type in _FUNCTION_LITERALS


def _takes_constructor(source: bytes, node: Node) -> bool:
    """``const { constructor: F } = function () {}``"""
    is_new = node.type == "variable_declarator"
    if not is_new and node.type != "assignment_expression":
        return False
    pattern = node.child_by_field_name("name" if is_new else "left")
    value = node.child_by_field_name("value" if is_new else "right")
    return (
        pattern is not None
        and pattern.type == "object_pattern"
        and _is_function(source, value)
        and not {"constructor", None}.isdisjoint(_taken_names(source, pattern))
    )


def _is_module_class(source: bytes, node: Node | None) -> bool:
    """``module.constructor``: the class of all modules. A new one can load any file as code."""
    return (
        _member_name(source, node) == "constructor"
        and _object_name(source, _object_of(node)) == "module"
    )


def _analyse_tree(
    result: FileAnalysis,
    code: str,
    deadline: Deadline,
    grammar: SourceParser,
    for_bun: bool,
    depth: int = 0,
    *,
    with_commands: bool = False,
) -> None:
    code = _as_node_reads(code)
    source = code.encode("utf-8", "replace")
    root = grammar.parse(source, deadline).root_node
    result.had_errors = result.invalid = root.has_error
    excerpts = Excerpts(code)
    has_escapes = _ESCAPED_ASCII_RE.search(code) is not None

    def add(kind: str, node: Node, detail: str = "") -> None:
        row = node.start_point.row
        result.add(kind, row + 1, excerpts[row], detail)

    addresses: set[str] = set()  # those with code in them that were read

    def add_module(name: str, node: Node, by_import: bool = False) -> None:
        if by_import and for_bun and _gives_a_type(source, node):
            result.run_as_code.add(name)
        if is_data_url(name):
            if name not in addresses:
                addresses.add(name)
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
        _analyse_tree(
            inner, text, deadline, JAVASCRIPT, for_bun, depth + 1, with_commands=with_commands
        )
        inner.finish()
        result.commands += (
            replace(c, line=node.start_point.row + 1, excerpt=excerpts[node.start_point.row])
            for c in inner.commands
        )
        if inner.had_errors:
            add(KIND_DYNAMIC_FUNCTION, node, detail)
        row = node.start_point.row
        for o in inner.observations:
            result.add(o.kind, row + 1, excerpts[row], o.detail)
        for specifier in [*inner.relative_requires, *inner.package_requires]:
            result.add_specifier(specifier)
        result.run_as_code |= inner.run_as_code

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

    def add_with(
        name: str, node: Node, module: str = "", kind: str = KIND_DYNAMIC_FUNCTION
    ) -> None:
        row = node.start_point.row
        result.add_with(module or _WITH_MODULE[name], row + 1, excerpts[row], kind)

    def add_unknown(call: Node, name: Node | None, loader: str) -> None:
        """A name that the code puts together, so that nobody can tell what is loaded."""
        if name is not None and name.type != "number":  # bundlers number their modules
            add(KIND_DYNAMIC_NAME, call, loader)

    def add_places(node: Node, around: _Around, called: str | None = None) -> None:
        for text in _joined_texts(source, node, around, called):
            row = node.start_point.row
            result.add_places(text, row + 1, excerpts[row])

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
            add_module(value, node)
        elif is_relative_specifier(value):
            result.worker_files.append(value)
        else:
            in_place(node, value)

    def add_bun(names: Iterable[str | None], node: Node) -> None:
        for name in names:
            if name == "secrets":  # the passwords that the system keeps
                add(KIND_SENSITIVE_PATH, node, "Bun.secrets")
                add(KIND_CREDENTIALS, node, KEYCHAIN)
            elif name == "env":
                add(KIND_ENV, node)
                environment.is_read = True
                if node.type not in _MEMBERS:
                    environment.take(node)
            elif name == "plugin":  # gives code for the modules that others load
                add(KIND_DYNAMIC_FUNCTION, node, "Bun.plugin")
            elif name is None or name in _BUN_MODULES:
                add(KIND_MODULE, node, _BUN_MODULES[name or "spawn"])

    def load(node: Node, given: Node | None, loader: str) -> None:
        name = _string_value(source, given)
        if name is None:
            add_unknown(node, _unwrap(given), loader)
        elif name not in _ONLY_MODULE_NAMES:  # else it was seen whatever the function is called
            add_module(name, node)

    names = _OtherNames(source)
    environment = _Environment(source, for_bun)
    commands = _Commands(source, result.path) if with_commands else None
    other_output = _OTHER_OUTPUT_RE.search(source) is not None
    has_jsx = False
    # Each node comes with the nodes around it: to look up a parent takes longer the deeper it is.
    stack = [root]
    stack_around: list[_Around] = [None]
    visited = 0
    while stack:
        node, around = stack.pop(), stack_around.pop()
        visited += 1
        if visited % STEPS_PER_CHECK == 0:
            deadline.check()
        kind = node.type
        if kind in _AMBIGUOUS and _is_ambiguous(source, node):
            result.had_errors = True
        if not node.is_named and not node.child_count:  # punctuation, or a word of the language
            continue
        if has_escapes and kind.endswith("identifier"):
            written = node_text(source, node)
            if _ESCAPED_ASCII_RE.search(written):
                add(KIND_MANGLED, node, decode_escapes(written)[:40])
        if kind in _WITHOUT_PARTS and not node.child_count:
            continue
        if kind in ("identifier", "shorthand_property_identifier"):
            name = _name(source, node) if has_escapes else node_text(source, node)
            if name == "eval":
                add(KIND_EVAL, node)
            elif name == "Function" or name in _HANDS_ON_LOADER:
                if handed := _handed_on_as(source, name, node, around):
                    add(handed, node, name)
            elif name == "fetch":
                if _is_called(node, around) or _is_handed_on(source, node, around):
                    add(KIND_NETWORK_CALL, node, name)
            elif name.startswith("_0x") and not _BIG_NUMBER_RE.fullmatch(name):
                add(KIND_MANGLED, node, name[:40])
            if for_bun and name == "Bun":
                add_bun(_bun_names(source, node, around), node)
        elif kind == "call_expression":
            _check_call(source, node, around, add, add_module, add_unknown, add_with, compiled)
            if _looks_up_environment(source, node):
                add(KIND_ENV, node)
                environment.is_read = True
            starts_program = _STARTS_IN_BUN if for_bun else _STARTS_PROGRAM
            _check_what_runs(source, node, add, add_with, starts_program)
            called = _member_name(source, _callee(node))
            gives_input = (
                called == "pipe" and _member_name(source, _first_argument(node)) == "stdin"
            )
            if gives_input and (
                other_output or not _is_output(source, _object_of(_callee(node)), around)
            ):
                add(KIND_SOCKET_SHELL, node)
            add_places(node, around, called)
        elif kind in ("import_statement", "export_statement"):
            name = _loaded_name(source, node)
            if name is not None:
                add_module(name, node, True)
            if name in ("process", "node:process") and kind == "import_statement":
                environment.nodes.append(node)
        elif kind == "new_expression":
            constructor = node.child_by_field_name("constructor")
            name = _member_name(source, constructor)
            if _makes_functions(source, name, constructor, _is_called(node, around)):
                compiled(node, -1)
                if _is_received(source, _last_argument(node)):
                    add(KIND_RECEIVED_CODE, node, "Function")
            elif name == "Script" and _object_name(source, _object_of(constructor)) == "vm":
                compiled(node, 0)
            elif name in _WITH_MODULE:
                add_with(name, node)
            elif (
                name == "Module" and _object_name(source, _object_of(constructor)) != "WebAssembly"
            ):
                result.add_with("module", node.start_point.row + 1, excerpts[node.start_point.row])
            elif _is_module_class(source, constructor):
                add(KIND_DYNAMIC_FUNCTION, node, "module")
            elif name == "Buffer":
                add(KIND_BUFFER, node)
            elif name == "Worker":
                add_worker(node)
            elif name in _NETWORK_CLASSES:
                add(KIND_NETWORK_CALL, node, name)
            else:
                _check_arguments(source, node, add, add_module)
        elif kind in _MEMBERS:
            name = _member_name(source, node)
            if name in _MEMBERS_THAT_RUN:
                _check_member(source, node, around, name, add, add_with)
            if name in SECRET_VARIABLES:
                add(KIND_SECRET_VARIABLE, node, name)
            elif (
                name in _NETWORK_PARTS
                and _object_name(source, _object_of(node)) in _HAS_NETWORK_PARTS
            ):
                add(KIND_NETWORK_CALL, node, name)
            if name is None and kind == "subscript_expression":
                environment.look_up(node)
            if (
                name == "env" and _object_name(source, _object_of(node)) == "process"
            ) or _looks_up_environment(source, node):
                add(KIND_ENV, node)
                environment.is_read = True
            elif name == "env":
                environment.look_at_part(node)
            elif name == "eval" and (
                # Libraries have their own .eval methods (page.eval); a computed lookup of "eval"
                # or eval taken from the global object is the built-in.
                kind == "subscript_expression"
                or _object_name(source, _object_of(node)) in _GLOBAL_OBJECTS
            ):
                add(KIND_EVAL, node)
            elif name in _NAMES_OF_PARTS:
                names.look_at_part(node, name)
            elif name in _HANDS_ON_LOADER or (
                name == "Function" and _object_name(source, _object_of(node)) in _GLOBAL_OBJECTS
            ):
                if handed := _handed_on_as(source, name, node, around):
                    add(handed, node, name)
            elif (
                name is None
                and kind == "subscript_expression"
                and node.child_by_field_name("index").type != "number"
                and (of := _object_name(source, _object_of(node))) in _GLOBAL_OBJECTS
                and (
                    _is_called(node, around)
                    # Many functions keep their "this" in a variable called self.
                    or (of != "self" and _is_handed_on(source, node, around))
                )
            ):
                add(KIND_DYNAMIC_NAME, node, "globalThis")
        elif kind in ("string", "template_string"):
            text = _string_content(source, node)
            row = node.start_point.row
            _check_text(result, text, row + 1, excerpts[row])
            add_places(node, around)
            if text.startswith("Runtime.") and text in _WITH_MODULE:
                add_with(text, node)
            elif _SCRIPT_ADDRESS_RE.match(text):  # whatever takes it
                address = _literal_value(source, node)
                if address is None or not data_url_code(address):  # the rest is added at run time
                    add(KIND_DYNAMIC_FUNCTION, node, "address")
                else:
                    add_module(address, node)
        elif kind in _TAKES_NAME:
            taken = _taken_name(source, node)
            if taken in _STARTERS:
                add(KIND_MODULE, node, "child_process")
            elif taken in _WITH_MODULE:
                add_with(taken, node)
            elif taken in ("_compile", "registerHooks"):
                add(KIND_DYNAMIC_FUNCTION, node, taken)
            elif taken == "eval" and kind == "pair_pattern":
                add(KIND_EVAL, node)
            elif taken in SECRET_VARIABLES:
                add(KIND_SECRET_VARIABLE, node, taken)
        elif kind in ("binary_expression", "array"):
            add_places(node, around)
        if kind in _MOVES_VALUES:
            environment.nodes.append(node)
        if commands is not None:
            commands.look_at(node, around)
        if kind in _GIVES_NAMES:
            names.look_at(node)
            if _takes_environment(source, node):
                add(KIND_ENV, node)
                environment.take(node)
            if _takes_constructor(source, node):
                add(KIND_DYNAMIC_FUNCTION, node, "constructor")
        if for_bun and kind in _BUN_PLACES:
            has_jsx = has_jsx or kind in _JSX
            add_bun(_bun_names(source, node, around), node)
            if kind == "new_expression" and _member_name(
                source, node.child_by_field_name("constructor")
            ) == ("ShadowRealm"):
                add(KIND_DYNAMIC_FUNCTION, node, "ShadowRealm")
        children = node.children
        if children:
            stack += reversed(children)  # a copy, as the node keeps this list
            stack_around += [(node, around)] * len(children)
    for node, given_to in environment.follow(deadline):
        add(KIND_ALL_VARIABLES, node, given_to)
    for node in environment.read_at:
        add(KIND_ENV, node)
    result.looks_up_variables |= environment.looks_up
    if commands is not None:
        result.commands += commands.found(excerpts, deadline)
        result.has_more_commands |= commands.is_cut_off
    for index, (node, meaning) in enumerate(names.uses()):
        if index % STEPS_PER_CHECK == 0:
            deadline.check()
        if meaning == "Worker":
            add_worker(node)
        elif meaning == "Function":
            compiled(node, -1)
        elif meaning in ("Module", "part"):
            add(KIND_DYNAMIC_FUNCTION, node, "module")
        else:
            load(node, _first_argument(node), meaning)
    if has_jsx:
        chosen = [m.groups() for m in in_time(_JSX_PRAGMA_RE.finditer(code), deadline)]
        for package in {"react", *(value for what, value in chosen if what == "ImportSource")}:
            for module in _JSX_MODULES:
                result.add_specifier(package + module)
        for function in sorted({v.rstrip(".") for what, v in chosen if what != "ImportSource"}):
            in_place(root, f"({function})(tag)", "JSX")


def _bun_names(source: bytes, node: Node, around: _Around) -> list[str | None]:
    """The parts of Bun's own module that code takes, and None for all of it."""
    kind = node.type
    if kind in ("identifier", "shorthand_property_identifier"):
        return [None] if _is_handed_on(source, node, around) else []
    if kind == "pair_pattern":  # const { Bun: b } = globalThis
        return [None] if _key_name(source, node) == "Bun" else []
    if kind in _MEMBERS:
        if _is_bun(source, _object_of(node)):
            return [_member_name(source, node)]
        if _member_name(source, node) == "Bun" and _is_handed_on(source, node, around):
            return [None]
        if (
            _member_name(source, node) == "env"
            and node_text(source, _object_of(node)) == "import.meta"
        ):
            return ["env"]
    elif kind in ("import_statement", "export_statement"):
        module = _loaded_name(source, node)
        if module == _BUN_NATIVE:
            return ["FFI"]
        if module == "bun":
            return _imported_names(source, node)
    elif kind == "variable_declarator":
        pattern = node.child_by_field_name("name")
        value = _unwrap(node.child_by_field_name("value"))
        if value is not None and value.type == "await_expression":
            value = next(iter(_operands(value)), None)
        if pattern.type == "object_pattern" and _is_bun(source, value):
            return _taken_names(source, pattern)
    elif kind == "call_expression":
        function = _unwrap(_callee(node))
        if _is_loader(source, function):
            module = _string_value(source, _first_argument(node))
            if module == _BUN_NATIVE:
                return ["FFI"]
            if around is not None and around[0].type == "await_expression":
                around = around[1]
            elif function.type == "import":  # import("bun").then(...)
                around = None
            if module == "bun" and (around is None or around[0].type not in _SHOWS_PARTS):
                return [None]
    return []


def _is_bun(source: bytes, node: Node | None) -> bool:
    return _object_name(source, node) in _BUN_OBJECTS or _member_name(source, node) == "Bun"


def _is_handed_on(source: bytes, node: Node, around: _Around) -> bool:
    """Whether an object goes somewhere as a whole, such as into a variable or a function.

    Then nobody can tell which parts of it are used. ``typeof x``, ``if (x)`` and ``x.part`` do not
    count, nor does ``const { part } = x``.
    """
    is_mixed = False  # as in "x || {}", of which the parts are not seen as those of x
    for _ in range(_MAX_LINKS):
        if around is None:
            return False
        parent, around = around
        kind = parent.type
        if kind == "binary_expression":
            operator = node_text(source, parent.child_by_field_name("operator"))
            is_last = parent.child_by_field_name("right") == node
            if operator not in ("||", "??") and not (operator == "&&" and is_last):
                return False
            is_mixed = True
        elif kind == "ternary_expression":
            if parent.child_by_field_name("condition") == node:
                return False
            is_mixed = True
        elif kind == "sequence_expression":
            if parent.end_byte != node.end_byte:  # not the last one, which is the value
                return False
        elif kind not in _TYPED and kind not in ("parenthesized_expression", "type_assertion"):
            break
        node = parent
    else:
        return True
    if parent.type in _ONLY_LOOKS:
        return False
    if parent.type == "export_specifier":
        return True
    if parent.type in _MEMBERS:
        return is_mixed
    if any(parent.child_by_field_name(part) == node for part in _NAMED_PARTS):
        return False
    given_to = parent.child_by_field_name("name")
    return is_mixed or given_to is None or given_to.type != "object_pattern"


def _gives_a_type(source: bytes, node: Node) -> bool:
    """Whether an import says what kind of file it loads, and not that it is data."""
    if node.type == "call_expression":
        arguments = node.child_by_field_name("arguments")
        given = _operands(arguments)[1:2] if arguments is not None else []
    else:
        given = [c for c in node.children if c.type == "import_attribute"]
    return any(not _DATA_TYPE_RE.fullmatch(node_text(source, part)) for part in given)


def _key_name(source: bytes, pair: Node) -> str | None:
    key = pair.child_by_field_name("key")
    if key.type == "computed_property_name":
        return _string_value(source, next(iter(_operands(key)), None))
    return _literal_value(source, key) or _name(source, key)


def _taken_name(source: bytes, node: Node) -> str | None:
    """What ``{ a }`` or ``{ a: b }`` takes from an object, and ``{ a as b }`` from a module."""
    if node.type == "shorthand_property_identifier_pattern":
        return _name(source, node)
    if node.type == "pair_pattern":
        return _key_name(source, node)
    if node.type == "import_specifier":
        given = node.child_by_field_name("name")
        return _member_name(source, given) or _string_value(source, given)
    return None


class _OtherNames:
    """Names that a file gives to what loads or makes code, and where it uses them.

    ``const r = createRequire(import.meta.url)`` or ``import { Worker as W }``. The uses are kept
    until the whole file was seen, as a function can stand before the line that names what it calls.
    A name can stand for several things, as nobody can tell which of them it is at some point.
    """

    def __init__(self, source: bytes) -> None:
        self._source = source
        self._meanings: defaultdict[str, set[str]] = defaultdict(set)
        self._made_by: defaultdict[str, set[str]] = defaultdict(set)  # by calling these functions
        self._functions: set[str] = set()
        self._others: set[str] = set()  # can be something else than a function
        self._constructor_of: defaultdict[str, set[str]] = defaultdict(set)
        self._calls: list[tuple[str, Node, Node | None]] = []  # the last one is f(...) in f(...)()
        self._constructed: list[tuple[str, Node]] = []  # f.constructor(node)
        self._parts: list[tuple[str, str, Node]] = []  # m.part
        self._found: list[Node] = []  # parts of modules that run code
        self._ends: dict[int, Node | None] = {}  # in a = b = c, what c is in the end

    def look_at(self, node: Node) -> None:
        kind = node.type
        if kind == "variable_declarator":
            self._give(node.child_by_field_name("name"), node.child_by_field_name("value"))
        elif kind == "assignment_expression":
            self._give(node.child_by_field_name("left"), node.child_by_field_name("right"))
        elif kind == "import_statement":
            self._import(node)
        elif kind in ("pair_pattern", "import_specifier"):
            given = node.child_by_field_name("value" if kind == "pair_pattern" else "alias")
            taken = _taken_name(self._source, node)
            if given is not None and given.type == "identifier":
                if taken in _RENAMED:
                    self._meanings[_name(self._source, given)].add(taken)
                elif taken == "constructor":
                    self._constructor_of[_name(self._source, given)].add("")
        elif kind in ("call_expression", "new_expression"):
            self._look_at_call(node)
        elif kind == "formal_parameters":
            for part in node.named_children:
                part = part.child_by_field_name("pattern") or part
                if part.type == "identifier":
                    self._others.add(_name(self._source, part))
        elif kind == "arrow_function":
            if (name := node.child_by_field_name("parameter")) is not None:
                self._others.add(_name(self._source, name))
        elif (name := node.child_by_field_name("name")) is not None:
            self._functions.add(_name(self._source, name))

    def look_at_part(self, node: Node, name: str) -> None:
        """``m.name``, which can be a part of a module that runs code."""
        of = _unwrap(_object_of(node))
        if _member_name(self._source, of) == "default" and of.type in _MEMBERS:
            of = _unwrap(_object_of(of))
        if of is None:
            return
        if of.type == "identifier":
            self._parts.append((_name(self._source, of), name, node))
        elif name in _PARTS_THAT_RUN.get(self._module(of), ()):
            self._found.append(node)

    def _module(self, value: Node | None) -> str:
        """The module that ``require("x")`` or ``await import("x")`` gives."""
        if value is not None and value.type == "await_expression":
            value = _unwrap(next(iter(_operands(value)), None))
        if value is None or value.type != "call_expression":
            return ""
        if not _is_loader(self._source, _unwrap(_callee(value))):
            # What compilers put around it: __importStar(require("x"))
            value = _unwrap(_first_argument(value))
            if value is None or value.type != "call_expression":
                return ""
            if not _is_loader(self._source, _unwrap(_callee(value))):
                return ""
        return _string_value(self._source, _first_argument(value)) or ""

    def _look_at_call(self, node: Node) -> None:
        called = _unwrap(_callee(node) or node.child_by_field_name("constructor"))
        made = called if called is not None and called.type == "call_expression" else None
        called = _unwrap(_callee(made)) if made is not None else called
        if called is None:
            return
        if called.type == "identifier":
            self._calls.append((_name(self._source, called), node, made))
            return
        if _member_name(self._source, called) == "constructor":
            of = _unwrap(_object_of(called))
            if of is not None and of.type == "identifier":
                self._constructed.append((_name(self._source, of), node))

    def _import(self, node: Node) -> None:
        module = _loaded_name(self._source, node)
        if module not in _PARTS_THAT_RUN:
            return
        if not _PARTS_THAT_RUN[module].isdisjoint(_imported_names(self._source, node)):
            self._found.append(node)
        for clause in node.children:
            for part in clause.children if clause.type == "import_clause" else ():
                name = part if part.type == "identifier" else None
                if part.type == "namespace_import":
                    name = next((c for c in part.children if c.type == "identifier"), None)
                if name is not None:
                    self._meanings[_name(self._source, name)].add(module)

    def _give(self, given: Node | None, value: Node | None) -> None:
        if value is not None and value.id in self._ends:
            value = self._ends[value.id]
        else:
            assigned: list[int] = []
            value = _unwrap(value, assigned)
            self._ends |= dict.fromkeys(assigned, value)
        if given is None or value is None:
            return
        module = (
            self._module(value) if value.type in ("call_expression", "await_expression") else ""
        )
        parts = _PARTS_THAT_RUN.get(module, frozenset())
        if given.type == "object_pattern" and parts & set(_taken_names(self._source, given)):
            self._found.append(given)
        if given.type != "identifier":
            return
        name = _name(self._source, given)
        (self._functions if value.type in _FUNCTION_LITERALS else self._others).add(name)
        if module in _PARTS_THAT_RUN:
            self._meanings[name].add(module)
        elif value.type == "call_expression":
            maker = _unwrap(_callee(value))
            if _member_name(self._source, maker) == "createRequire":
                self._meanings[name].add("require")
            elif maker is not None and maker.type == "identifier":
                self._made_by[name].add(_name(self._source, maker))
        elif _is_module_class(self._source, value):
            self._meanings[name].add("module")
        elif (meant := _member_name(self._source, value)) == "constructor":
            of = _unwrap(_object_of(value))
            is_name = of is not None and of.type == "identifier"
            self._constructor_of[name].add(_name(self._source, of) if is_name else "")
        elif meant in _RENAMED and meant != name:
            of = _object_of(value)
            # Parsers have a "Function" of their own among the kinds of values that they know.
            if (
                meant != "Function"
                or of is None
                or _object_name(self._source, of) in _GLOBAL_OBJECTS
            ):
                self._meanings[name].add(meant)

    def uses(self) -> Iterator[tuple[Node, str]]:
        """Where the names are used, with what is used there."""
        # Minified code gives one letter to a function here and to an object there.
        functions = self._functions - self._others
        for name, makers in self._made_by.items():
            if any("createRequire" in self._meanings.get(maker, ()) for maker in makers):
                self._meanings[name].add("require")
        for name, node, made in self._calls:
            for meaning in sorted(self._meanings.get(name, ())):
                if name in _RENAMED:  # those are seen by their own name
                    continue
                if meaning in _MODULE_MODULE:
                    if node.type == "new_expression":
                        yield node, "Module"
                elif meaning in _RENAMED and (made is not None) == (meaning == "createRequire"):
                    yield node, "require" if made is not None else meaning
            if constructed := self._constructor_of.get(name):
                if made is not None:
                    yield made, "Function"
                elif not constructed.isdisjoint(functions):
                    yield node, "Function"
        for name, node in self._constructed:
            if name in functions:
                yield node, "Function"
        for name, part, node in self._parts:
            if any(part in _PARTS_THAT_RUN.get(m, ()) for m in self._meanings.get(name, ())):
                yield node, "part"
        for node in self._found:
            yield node, "part"


# How ``process.env`` is called among the names of a file. Attributes start with a dot, and no other
# name has one.
_ENVIRONMENT = "process.env"
_PROCESS = "process"
# Where the object with the variables in it can get another name: "p = process", "f(process)" and
# "import p from 'process'". Only a hint that it is worth looking for one.
_HANDS_ON_PROCESS_RE = re.compile(
    rb"(?:[=(,:?|&\[]|\breturn)\s*+(?:\w++\s*+\.\s*+)?+process\s*+(?![\w$.\[:=(])"
    rb"|['\"`](?:node:)?process['\"`]|[{,]\s*+process\s*+:|\bglobal(?:This)?\s*+\["
)
_NAMES_ENV_RE = re.compile(rb"['\"`]env['\"`]")
_ARGUMENT = "argument "  # how the names of what functions are given start


class _Environment:
    """Follows the object with all environment variables through a file.

    ``const data = { env: process.env }``, or ``send(collect())`` with functions of the file.
    Variables are told apart by the function that declares them, because minified code uses the same
    letters everywhere, but attributes only by name. What something is given anywhere counts,
    whatever the order.
    """

    def __init__(self, source: bytes, for_bun: bool) -> None:
        self._source = source
        self._for_bun = for_bun
        # Most files do nothing with it, so what the walk finds is only kept until the end of it.
        self.is_read = False
        self.looks_up = False  # whether the file reads variables by names that change
        self.nodes: list[Node] = []  # of ``_MOVES_VALUES``, in the order of the file
        self._taking: set[int] = set()

        self._declared: defaultdict[int, set[str]] = defaultdict(set)  # by the function
        self._around: list[Node] = []  # the functions around a node
        self._declared_by: defaultdict[str, list[int]] = defaultdict(list)  # of those around it
        self._found: list[str] = []  # names of the object
        self._looked_up: set[str] = set()
        # What else has it, for each name that has it: another name, or a call that is given it.
        self._uses: defaultdict[str, list[str | tuple[Node, str]]] = defaultdict(list)
        self._env_of: dict[str, Node] = {}  # ``p.env``, by what p is
        self.read_at: list[Node] = []  # where that is so

    def take(self, node: Node) -> None:
        """``const { env: name } = process`` or ``import { env as name } from "process"``"""
        self.is_read = True
        self._taking.add(node.id)
        if node.type not in _MOVES_VALUES:
            self.nodes.append(node)

    def look_up(self, node: Node) -> None:
        """``object[name]``, with a name that changes."""
        if _member_name(self._source, _object_of(node)) == "env":
            self.looks_up = True
        else:
            self.nodes.append(node)

    def look_at_part(self, node: Node) -> None:
        """``p.env``, which is what is looked for if p is process under another name."""
        self.nodes.append(node)

    def follow(self, deadline: Deadline) -> list[tuple[Node, str]]:
        """Where all variables are given to something at once, and to what."""
        renames = _HANDS_ON_PROCESS_RE.search(self._source) is not None
        if not self.is_read and not renames:
            return []
        for node in in_time(self.nodes, deadline):
            self._leave_functions(node)
            self._declare(node)
        self._around.clear()
        for node in in_time(self.nodes, deadline):
            self._leave_functions(node)
            self._look_at(node)
        for name in self._names_of_process() if renames else ():
            if node := self._env_of.get(f"env of {name}"):
                self.read_at.append(node)
                self.is_read = True
                self._found.append(f"env of {name}")
        gathered: dict[int, tuple[Node, str]] = {}
        # A function that goes through the names of what it is given mostly copies that, so these
        # come last and count for less.
        passed: list[str] = []
        seen: set[str] = set()
        for pending in ([_ENVIRONMENT, *self._found], passed):
            while pending:
                if (name := pending.pop()) in seen:
                    continue
                seen.add(name)
                for use in in_time(self._uses.get(name, ()), deadline):
                    if isinstance(use, str):
                        (passed if use.startswith(_ARGUMENT) else pending).append(use)
                    elif pending is not passed or use[1] not in _LISTS_NAMES:
                        gathered[use[0].id] = use
            if pending is not passed:
                self.looks_up |= not self._looked_up.isdisjoint(seen)
        return sorted(gathered.values(), key=lambda found: found[0].start_byte)

    def _names_of_process(self) -> set[str]:
        """The variables that hold the object which has the variables of the environment."""
        found: set[str] = set()
        pending = [_PROCESS]
        while pending:
            if (name := pending.pop()) not in found:
                found.add(name)
                pending += (use for use in self._uses.get(name, ()) if isinstance(use, str))
        return found - {_PROCESS}

    # Which variable a name is

    def _leave_functions(self, node: Node) -> None:
        while self._around and self._around[-1].end_byte <= node.start_byte:
            function = self._around.pop()
            for name in self._declared[function.id]:
                if declared_by := self._declared_by[name]:
                    declared_by.pop()

    def _declare(self, node: Node) -> None:
        kind, to = node.type, None
        if kind == "variable_declarator" or kind in _DECLARATIONS or kind in _CLASSES:
            to = node.child_by_field_name("name")
        elif kind == "catch_clause":
            to = node.child_by_field_name("parameter")
        elif kind == "for_in_statement" and node.child_by_field_name("kind") is not None:
            to = node.child_by_field_name("left")
        if self._around:
            self._declared[self._around[-1].id].update(self._names_given(to))
        if kind in _FUNCTIONS:
            self._around.append(node)
            for part in _parameters(node):
                self._declared[node.id].update(self._names_given(part))

    def _names_given(self, pattern: Node | None) -> Iterator[str]:
        pending = [pattern] if pattern is not None else []
        while pending:
            part = pending.pop()
            if part.type in _NAME_TYPES or part.type == _CLASS_NAME:
                yield _name(self._source, part)
            elif part.type == "pair_pattern":
                pending.append(part.child_by_field_name("value"))
            elif part.type in ("assignment_pattern", "object_assignment_pattern"):
                pending.append(part.child_by_field_name("left"))
            elif part.type in ("object_pattern", "array_pattern", "rest_pattern"):
                pending += _operands(part)

    def _variable(self, node: Node) -> str:
        name = _name(self._source, node)
        declared_by = self._declared_by.get(name)
        return _variable_of(name, declared_by[-1]) if declared_by else name

    # What is given to what

    def _look_at(self, node: Node) -> None:
        kind = node.type
        if node.id in self._taking:
            self._take(node)
        if kind in ("call_expression", "new_expression"):
            self._look_at_call(node)
        elif kind == "import_statement":  # import p from "process"
            for clause in node.children:
                for part in clause.children if clause.type == "import_clause" else ():
                    if part.type == "namespace_import":
                        part = next((c for c in part.children if c.type == "identifier"), part)
                    if part.type == "identifier":
                        self._uses[_PROCESS].append(self._variable(part))
        elif kind in _MEMBERS and _member_name(self._source, node) == "env":
            self._env_of.setdefault(f"env of {self._reached(_object_of(node))}", node)
        elif kind == "subscript_expression":
            self._looked_up |= self._names_in(_object_of(node))
        elif kind == "for_in_statement":  # for (const name in process.env)
            value = node.child_by_field_name("right")
            self._give(value, (node, "for"))
            if node.child_by_field_name("operator").type == "of":
                self._assign(node.child_by_field_name("left"), value)
        elif kind in ("return_statement", "yield_expression"):
            if self._around and (given := _operands(node)):
                self._give(given[0], _result(self._around[-1].id))
        elif kind in _FUNCTIONS:
            self._enter(node)
        elif kind in _CLASSES:
            body = node.child_by_field_name("body")
            for part in body.children if body is not None else ():
                name = part.child_by_field_name("name")
                if part.type == "method_definition" and self._attribute(name) == ".constructor":
                    self._name_function(self._reached(node.child_by_field_name("name")), part)
        elif kind in _GIVES_VALUE or kind in _FIELDS or kind == "pair":
            value = node.child_by_field_name("value") or node.child_by_field_name("right")
            names = ("name", "left", "property", "key")
            self._assign(next(filter(None, map(node.child_by_field_name, names)), None), value)

    def _look_at_call(self, node: Node) -> None:
        called = _unwrap(_callee(node) or _constructor(node))
        given = node.child_by_field_name("arguments")
        arguments = _operands(given) if given is not None else []
        name = _member_name(self._source, called)
        if name in _GATHERS:
            self._give(given, (node, name))
        if name in _PASSES_ON:
            self._give(given, _result(node.id))
        if name == "assign" and arguments:  # Object.assign(data, process.env)
            self._assign(arguments[0], given)
        if called is not None and called.type in _FUNCTION_LITERALS:  # (function (e) {})(x)
            function = f"function {called.id}"
            self._name_function(function, called)
        elif not (function := self._reached(called)):
            return
        for at, value in enumerate(arguments):
            self._give(value, _argument(at, function), _argument("any", function))

    def _enter(self, node: Node) -> None:
        name = node.child_by_field_name("name")
        if name is not None:
            self._name_function(self._reached(name), node)
        self._around.append(node)
        for declared in self._declared[node.id]:
            self._declared_by[declared].append(node.id)
        if node.type == "arrow_function":
            self._give(node.child_by_field_name("body"), _result(node.id))

    def _name_function(self, name: str, function: Node) -> None:
        self._uses[_result(function.id)].append(f"result of {name}")
        for at, part in enumerate(_parameters(function)):
            which = "any" if part.type == "rest_pattern" else at
            if part.type in ("rest_pattern", "assignment_pattern"):
                part = next(iter(_operands(part)), part)
            if part.type == "identifier":
                parameter = _variable_of(_name(self._source, part), function.id)
                self._uses[_argument(which, name)].append(parameter)

    def _assign(self, to: Node | None, value: Node | None) -> None:
        if value is not None and value.type in _FUNCTION_LITERALS:
            if name := self._reached(to):
                self._name_function(name, value)
            return
        if to is not None and to.type == "object_pattern":
            for part in _operands(to):  # const { env } = p
                taken = _taken_name(self._source, part)
                given = part.child_by_field_name("value") or part
                held = self._variable(given) if given.type in _NAME_TYPES else ""
                if taken == _PROCESS and _object_name(self._source, value) in _GLOBAL_OBJECTS:
                    self._uses[_PROCESS].append(held)
                elif taken == "env":
                    for name in self._names_in(value):
                        self._env_of.setdefault(f"env of {name}", part)
                        self._uses[f"env of {name}"].append(held)
            # const { PATH, ...others } = process.env
            rest = (part for part in _operands(to) if part.type == "rest_pattern")
            to = next((_operands(part)[0] for part in rest if _operands(part)), None)
        if name := self._reached(to):
            self._give(value, name)
        of = _object_of(to)
        if of is not None and of.type == "identifier":  # data.env = process.env
            self._give(value, self._variable(of))

    def _reached(self, node: Node | None) -> str:
        """The variable or the attribute that ``node`` is, or ""."""
        if node is None:
            return ""
        if node.type in _NAME_TYPES or node.type == _CLASS_NAME:
            return self._variable(node)
        return self._attribute(node)

    def _attribute(self, node: Node | None) -> str:
        if node is None:
            return ""
        is_key = node.type == "property_identifier"
        name = _name(self._source, node) if is_key else _member_name(self._source, node)
        return f".{name}" if name else ""

    def _take(self, node: Node) -> None:
        pending = [node.child_by_field_name("name") or node]
        while pending:
            part = pending.pop()
            if part.type not in _TAKES_NAME:
                pending += _operands(part)
            elif _taken_name(self._source, part) == "env":
                given = part.child_by_field_name("value") or part.child_by_field_name("alias")
                is_plain = given is None or given.type != "identifier"
                self._found.append("env" if is_plain else self._variable(given))
                if is_plain and (declared_by := self._declared_by.get("env")):
                    self._found.append(_variable_of("env", declared_by[-1]))

    def _give(self, value: Node | None, *uses: str | tuple[Node, str]) -> None:
        for name in self._names_in(value):
            self._uses[name] += uses

    def _names_in(self, value: Node | None) -> set[str]:
        """The names of what ``value`` can be, or hold.

        What is in a call or an assignment has a name of its own, so nothing is read twice.
        """
        found: set[str] = set()
        pending = [value] if value is not None else []
        while pending:
            part = pending.pop()
            if part.type in _NAME_TYPES:
                found.add(self._variable(part))
            elif part.type in _MEMBERS:
                found.add(_ENVIRONMENT if self._is_environment(part) else self._attribute(part))
                if _object_name(self._source, part) == _PROCESS:
                    found.add(_PROCESS)
                elif _member_name(self._source, part) == "env":
                    found.add(f"env of {self._reached(_object_of(part))}")
            elif part.type == "assignment_expression":
                found.add(self._reached(part.child_by_field_name("left")))
            elif part.type in ("call_expression", "new_expression"):
                called = _unwrap(_callee(part) or _constructor(part))
                if _object_name(self._source, part) == _PROCESS:  # require("process")
                    found.add(_PROCESS)
                elif _looks_up_environment(self._source, part):
                    found.add(_ENVIRONMENT)
                elif _member_name(self._source, called) in _PASSES_ON:
                    found.add(_result(part.id))
                elif called is not None and called.type in _FUNCTION_LITERALS:
                    found.add(_result(called.id))
                else:
                    found.add(f"result of {self._reached(called)}")
            elif part.type in _HOLDS or part.type in _TYPED:
                pending += _given_on(part)
        return found - {""}

    def _is_environment(self, node: Node) -> bool:
        """``process.env`` and, in Bun, ``Bun.env`` and ``import.meta.env``."""
        if _looks_up_environment(self._source, node):
            return True
        if _member_name(self._source, node) != "env":
            return False
        of = _object_of(node)
        if _object_name(self._source, of) == "process":
            return True
        is_meta = of is not None and node_text(self._source, of) == "import.meta"
        return self._for_bun and (is_meta or _is_bun(self._source, of))


UNKNOWN = "$unknown"  # what does not show in the text, as a shell would write it
_MAX_COMMANDS = 1000  # of one file
_MAX_COMMAND_CHARS = 10_000
_MAX_CHOICES = 20  # of values for one name or expression
_MAX_BLOCKS = 50  # around a "return" that are looked at for the function
_MAX_COMMAND_DEPTH = 12
_MAX_COMMAND_STEPS = 50_000  # parts of expressions looked at for the commands of one file
_RUNNERS = (
    r"(?:node|nodejs|bun|deno|tsx|ts-node|bash|sh|zsh|dash|ksh|cmd|powershell|pwsh|"
    r"python[\d.]*|py|perl|ruby|php|npm|npx|yarn|pnpm|source|call|start)(?:\.exe|\.cmd)?"
)
_RUNNER_RE = re.compile(rf"(?:[\w.:/\\-]*[/\\])?{_RUNNERS}", re.IGNORECASE)
# "node -r ./x.js", but not "node is needed": an option or something like the path of a file stands
# behind the program, or the word that makes a package manager run something.
_LIKE_COMMAND_RE = re.compile(
    rf"(?:^|[;&|(\n])[ \t]*+(?:sudo[ \t]++)?(?:[\w.:/\\-]*[/\\])?{_RUNNERS}[ \t]++"
    r"(?:-|['\"]?[\w@:-]*+[./\\$]|(?:run|exec|x|start|test|install|i)\b)",
    re.IGNORECASE,
)
_RUNS_FILE_OF_NODE = frozenset({"fork", "Worker"})
_GO_THROUGH = frozenset({"map", "forEach", "filter", "find", "some", "every", "flatMap"})
_SAME_LIST = frozenset({"concat", "filter", "slice", "reverse", "sort", "flat"})
_SETS_PRIMARY = frozenset({"setupPrimary", "setupMaster"})
_RUNS_COMMAND = (_STARTS_IN_BUN | _RUNS_FILE_OF_NODE | _SETS_PRIMARY) | {
    "chdir",
    "execve",
    "execa",
    "execaSync",
    "execaCommand",
    "execaCommandSync",
    "execaNode",
}
_PARTS_OF_STARTERS = frozenset({"sync", "command", "commandSync", "node"})
_STARTER_NAME_RE = re.compile(r"spawn|exec", re.IGNORECASE)
# Modules that start programs, also for others.
_START_FOR_OTHERS = frozenset(
    {"child_process", "execa", "cross-spawn", "cross-spawn-promise", "shelljs", "zx", "cluster"}
    | {"tinyexec", "tinyspawn", "nano-spawn", "npm-run", "spawn-sync", "node-pty", "bun"}
    | {"foreground-child", "sudo-prompt"}
)
_OWN_PROGRAM = frozenset({"process.execPath", "process.argv0"})
# These give the text or the path that they are given, or one that means the same.
_SAME_TEXT = frozenset(
    {"toString", "valueOf", "String", "trim", "trimEnd", "trimStart", "quote", "escape"}
    | {"normalize", "toNamespacedPath", "realpathSync", "resolveSync", "fileURLToPath"}
)
_IN_ENCODINGS = frozenset({"base64", "base64url", "hex"})


class _Commands:
    """The commands with which a file starts programs, as far as its text shows them.

    Names stand for all that the file gives them, whatever the scope, and a parameter for all that
    the function is called with. Where an expression can give several texts, each of them counts,
    but not each combination with those of the others.
    """

    def __init__(self, source: bytes, path: str) -> None:
        self._source = source
        self._file = posixpath.basename(path)
        self._calls: list[Node] = []
        self._texts: list[Node] = []
        self._given: defaultdict[str, list[Node]] = defaultdict(list)  # attributes as ".name"
        self._parameters: defaultdict[str, list[tuple[str, int]]] = defaultdict(list)
        self._called: defaultdict[str, list[Node]] = defaultdict(list)
        self._returned: defaultdict[str, list[Node]] = defaultdict(list)  # by the function
        self._added: defaultdict[str, list[Node]] = defaultdict(list)  # "name += value"
        self._pushed: defaultdict[str, list[Node]] = defaultdict(list)  # name.push(value)
        self._set: list[Node] = []  # "process.env.NAME = value"
        self._known: dict[str, list[str]] = {}
        self._known_lists: dict[str, list[list[str]]] = {}
        self._steps = 0
        self.is_cut_off = False

    def look_at(self, node: Node, around: _Around) -> None:
        kind = node.type
        if kind == "call_expression":
            self._look_at_call(node)
        elif kind == "new_expression":
            if _member_name(self._source, _constructor(node)) == "Worker":
                self._calls.append(node)
        elif kind == "return_statement":
            if (given := _operands(node)) and (name := self._name_around(around)):
                self._returned[name].append(given[0])
        elif kind == "for_in_statement":
            to = node.child_by_field_name("left")
            if to is not None and to.type == "identifier":
                self._given[_name(self._source, to)].append(node.child_by_field_name("right"))
        elif kind == "augmented_assignment_expression":
            if name := self._name_of(node.child_by_field_name("left")):
                self._added[name].append(node.child_by_field_name("right"))
        elif kind in ("string", "template_string"):
            text = _string_content(self._source, node)
            if len(text) <= _MAX_COMMAND_CHARS and _LIKE_COMMAND_RE.search(text):
                while around is not None and _is_sum(around[0]):
                    node, around = around
                self._texts.append(node)
        elif kind in _GIVES_VALUE or kind == "pair":
            parts = map(node.child_by_field_name, ("name", "left", "key"))
            to = next(filter(None, parts), None)
            value = node.child_by_field_name("value") or node.child_by_field_name("right")
            if value is not None and (name := self._name_of(to)):
                self._given[name].append(value)
                self._name_function(name, value)
                of = _object_name(self._source, _object_of(to))
                if of == "process.env" and kind == "assignment_expression":
                    self._set.append(node)
        elif kind in _DECLARATIONS or kind == "method_definition":
            self._name_function(self._name_of(node.child_by_field_name("name")), node)

    def _name_of(self, node: Node | None) -> str:
        if node is None:
            return ""
        if node.type in _NAME_TYPES:
            return _name(self._source, node)
        if node.type in _MEMBERS:
            name = _member_name(self._source, node)
        else:
            name = _key_text(self._source, node)
        return f".{name}" if name else ""

    def _name_around(self, around: _Around) -> str:
        """The name of the function that a "return" belongs to."""
        for _ in range(_MAX_BLOCKS):
            if around is None:
                return ""
            node, around = around
            if node.type in _FUNCTIONS:
                if (name := node.child_by_field_name("name")) is not None:
                    return self._name_of(name)
                given = around[0] if around is not None else node
                parts = map(given.child_by_field_name, ("name", "left", "key"))
                return self._name_of(next(filter(None, parts), None))
        return ""

    def _name_function(self, name: str, function: Node) -> None:
        parameters = _parameters(function) if function.type in _FUNCTIONS else []
        body = function.child_by_field_name("body")
        if function.type == "arrow_function" and body is not None:
            self._returned[name].append(body)
        for index, part in enumerate(parameters):
            if part.type == "assignment_pattern":
                part = part.child_by_field_name("left")
            if part is not None and part.type == "identifier":
                self._parameters[_name(self._source, part)].append((name, index))

    def _look_at_call(self, node: Node) -> None:
        called = _unwrap(_callee(node))
        name = _member_name(self._source, called)
        first = _unwrap(_first_argument(node))
        if name in _RUNS_COMMAND or self._is_runner(first):
            self._calls.append(node)
        elif name in _PARTS_OF_STARTERS:  # spawn.sync(...), execa.command(...)
            of = _object_of(called)
            loaded = _first_argument(of) if of is not None else None  # require("cross-spawn").sync
            of = _string_value(self._source, loaded) or _member_name(self._source, of)
            if of and _STARTER_NAME_RE.search(of):
                self._calls.append(node)
        if called is not None and (own := self._name_of(called)):
            self._called[own].append(node)
        if name in _GO_THROUGH and first is not None and first.type in _FUNCTION_LITERALS:
            for part in _parameters(first)[:1]:
                if part.type == "identifier":
                    self._given[_name(self._source, part)].append(_object_of(called))
        elif name in ("push", "unshift") and (to := self._name_of(_unwrap(_object_of(called)))):
            self._pushed[to] += _operands(node.child_by_field_name("arguments"))

    def _is_runner(self, node: Node | None) -> bool:
        if node is None:
            return False
        if node.type in _MEMBERS:
            return _object_name(self._source, node) in _OWN_PROGRAM
        return node.type == "string" and bool(
            _RUNNER_RE.fullmatch(_string_value(self._source, node) or "")
        )

    def found(self, excerpts: Excerpts, deadline: Deadline) -> Iterator[Command]:
        seen: set[tuple[str, bool]] = set()
        for node in self._set:  # for all programs that are started later
            name = _member_name(self._source, node.child_by_field_name("left")) or ""
            for text in self._values(node.child_by_field_name("right")):
                if name.isidentifier() and text != UNKNOWN:
                    row = node.start_point.row
                    yield Command(f"{name}={shlex.quote(text)} :", row + 1, excerpts[row], True)
        for is_started, nodes in ((True, self._calls), (False, self._texts)):
            for node in in_time(nodes, deadline):
                row = node.start_point.row
                for text in self._of_call(node) if is_started else self._values(node):
                    if len(seen) >= _MAX_COMMANDS:
                        self.is_cut_off = True
                        return
                    if text.strip() and (text, is_started) not in seen:
                        seen.add((text, is_started))
                        yield Command(text, row + 1, excerpts[row], is_started)

    # What a call starts

    def _of_call(self, node: Node) -> Iterator[str]:
        name = _member_name(self._source, _callee(node) or _constructor(node))
        arguments = node.child_by_field_name("arguments")
        if arguments is None:
            return
        if arguments.type == "template_string":
            yield from self._values(arguments)
            return
        given = _operands(arguments)
        if not given:
            return
        options = [part for part in given if part.type == "object"]
        before = self._settings(options)
        if name in _SETS_PRIMARY:
            for text in self._option(options, "exec"):
                yield f"{before}node {shlex.quote(text)}"
            return
        programs = self._lists(given[0]) if name != "execve" else [["exec"]]
        words = self._lists(given[1]) if len(given) > 1 and given[1].type != "object" else []
        if name == "execve":
            words = [items[1:] for items in words]
            programs = [[text] for text in self._values(given[0])]
        if name == "chdir":
            yield from (f"cd {shlex.quote(text)}" for text in self._values(given[0]))
            return
        if name in _RUNS_FILE_OF_NODE:
            flags = [flag for flags in self._list_options(options, "execArgv") for flag in flags]
            programs = [["node", *flags, *program] for program in programs]
        for program in programs:
            for more in words or [[]]:
                # A single text is a command for a shell, or the name of a program.
                whole = len(program) == 1 and (not more or " " in program[0].strip())
                first = program[0] if whole else shlex.join(program)
                yield before + " ".join([first, *map(shlex.quote, more)])

    def _settings(self, options: list[Node]) -> str:
        """The folder and the variables that a program is started with, as a shell sets them."""
        folders = [f"cd {shlex.quote(text)} && " for text in self._option(options, "cwd")[:1]]
        variables = []
        for given in self._parts(options, "env"):
            for pair in _operands(given)[:_MAX_LINKS] if given.type == "object" else ():
                name = _key_text(self._source, pair.child_by_field_name("key"))
                if pair.type == "pair" and name and name.isidentifier():
                    text = self._values(pair.child_by_field_name("value"))[0]
                    variables.append(f"{name}={shlex.quote(text)} ")
        return "".join([*folders, *variables])

    def _parts(self, options: list[Node], name: str) -> Iterator[Node]:
        for option in options:
            for pair in _operands(option):
                key = pair.child_by_field_name("key") if pair.type == "pair" else None
                if key is not None and _key_text(self._source, key) == name:
                    yield _unwrap(pair.child_by_field_name("value"))

    def _option(self, options: list[Node], name: str) -> list[str]:
        return [text for part in self._parts(options, name) for text in self._values(part)]

    def _list_options(self, options: list[Node], name: str) -> list[list[str]]:
        return [words for part in self._parts(options, name) for words in self._lists(part)]

    # What an expression can give

    def _lists(self, node: Node | None, depth: int = 0) -> list[list[str]]:
        """The lists of words that an expression can give. A text is a list of one."""
        node = _unwrap(node)
        if node is None or not self._may_go_on(depth):
            return [[UNKNOWN]]
        if node.type == "array":
            parts = [
                self._lists(part.named_children[0], depth + 1)
                if part.type == "spread_element" and part.named_children
                else [[text] for text in self._values(part, depth + 1)]
                for part in _operands(node)
            ]
            most = min(max(map(len, parts), default=1), _MAX_CHOICES)
            return [
                [word for part in parts for word in part[min(turn, len(part) - 1)]]
                for turn in range(most)
            ]
        if node.type not in _NAME_TYPES and node.type not in _MEMBERS:
            return self._work_out_list(node, depth)
        name = self._name_of(node)
        if name not in self._known_lists:
            self._known_lists[name] = [[UNKNOWN]]  # for a name that is given to itself
            self._known_lists[name] = self._work_out_list(node, depth)
        return self._known_lists[name]

    def _work_out_list(self, node: Node, depth: int) -> list[list[str]]:
        inner = self._choices(node)
        name = _member_name(self._source, _callee(node)) if node.type == "call_expression" else ""
        if name in _SAME_LIST:
            inner = [_object_of(_callee(node))]
        if inner and any(_leads_to_list(part) for part in inner):
            found = [words for part in inner for words in self._lists(part, depth + 1)]
            more = self._pushed.get(self._name_of(node), []) if node.type in _NAME_TYPES else []
            if name == "concat":
                more = _operands(node.child_by_field_name("arguments"))
            for part in more:
                added = self._lists(part, depth + 1)
                found = [[*words, *added[0]] for words in found]
            return found[:_MAX_CHOICES] or [[UNKNOWN]]
        return [[text] for text in self._values(node, depth)]

    def _choices(self, node: Node) -> list[Node]:
        """The expressions of which one gives the value."""
        kind = node.type
        if kind == "ternary_expression":
            parts = [
                node.child_by_field_name("consequence"),
                node.child_by_field_name("alternative"),
            ]
        elif kind == "binary_expression" and not _is_sum(node):
            parts = [node.child_by_field_name("left"), node.child_by_field_name("right")]
        elif kind == "assignment_expression":
            parts = [node.child_by_field_name("right")]
        elif kind == "await_expression":
            parts = _operands(node)[:1]
        elif kind in _NAME_TYPES or kind in _MEMBERS:
            name = self._name_of(node)
            parts = list(self._given.get(name, ()))
            for function, index in self._parameters.get(name, ()):
                for call in [
                    *self._called.get(function, ()),
                    *self._called.get(f".{function}", ()),
                ]:
                    given = call.child_by_field_name("arguments")
                    parts += (_operands(given) if given is not None else [])[index : index + 1]
        else:
            return []
        return [part for part in parts if part is not None][: 4 * _MAX_CHOICES]

    def _may_go_on(self, depth: int) -> bool:
        self._steps += 1
        self.is_cut_off = self.is_cut_off or self._steps >= _MAX_COMMAND_STEPS
        return depth < _MAX_COMMAND_DEPTH and not self.is_cut_off

    def _values(self, node: Node | None, depth: int = 0) -> list[str]:
        """The texts that an expression can give, with ``UNKNOWN`` for the parts that do not show.
        There is always one."""
        node = _unwrap(node)
        if node is None or not self._may_go_on(depth):
            return [UNKNOWN]
        found = list(dict.fromkeys(self._work_out(node, depth + 1)))[:_MAX_CHOICES]
        return [text[:_MAX_COMMAND_CHARS] for text in found] or [UNKNOWN]

    def _work_out(self, node: Node, depth: int) -> list[str]:
        kind = node.type
        if kind == "string":
            return [_literal_value(self._source, node) or ""]
        if kind == "template_string":
            return self._joined(
                [
                    self._values(next(iter(_operands(part)), None), depth)
                    if part.type == "template_substitution"
                    else [decode_escapes(node_text(self._source, part))]
                    for part in node.children
                    if part.is_named
                ]
            )
        if _is_sum(node):
            parts = []
            while _is_sum(node):
                parts.append(node.child_by_field_name("right"))
                node = node.child_by_field_name("left")
            return self._joined([self._values(part, depth) for part in (node, *reversed(parts))])
        if kind == "number":
            return [node_text(self._source, node)]
        if kind == "call_expression":
            return self._of_function(node, depth)
        if kind == "new_expression":  # new URL("./x.js", import.meta.url)
            return self._beside(_first_argument(node), depth)
        if kind in _MEMBERS or kind in _NAME_TYPES:
            text = node_text(self._source, node)
            if _object_name(self._source, node) in _OWN_PROGRAM or (
                kind == "subscript_expression" and text.replace(" ", "") == "process.argv[0]"
            ):
                return ["node"]
            if text in (HERE, "import.meta.dirname", "import.meta.dir"):
                return [HERE]
            if text in ("__filename", "import.meta.filename", "import.meta.path"):
                return [f"{HERE}/{self._file}"]
            name = self._name_of(node)
            if name in self._known:
                return self._known[name]
            self._known[name] = [UNKNOWN]  # for a name that is given to itself
            found = [text for part in self._choices(node) for text in self._values(part, depth)]
            if added := self._added.get(name):
                parts = [found or [""], *(self._values(part, depth) for part in added[:_MAX_LINKS])]
                found += self._joined(parts)
            self._known[name] = found = list(dict.fromkeys(found))[:_MAX_CHOICES]
            return found
        if kind == "array":  # one of its values, for code that goes through them
            return [text for part in _operands(node) for text in self._values(part, depth)]
        return [text for part in self._choices(node) for text in self._values(part, depth)]

    def _joined(self, parts: list[list[str]], between: str = "") -> list[str]:
        most = min(max(map(len, parts), default=1), _MAX_CHOICES)
        return [
            between.join(part[min(turn, len(part) - 1)] for part in parts)[:_MAX_COMMAND_CHARS]
            for turn in range(most)
        ]

    def _beside(self, given: Node | None, depth: int) -> list[str]:
        """A path that is meant from the folder of the file."""
        found = self._values(given, depth)
        return [f"{HERE}/{text}" if is_relative_specifier(text) else text for text in found]

    def _of_function(self, node: Node, depth: int) -> list[str]:
        called = _unwrap(_callee(node))
        name, of = _member_name(self._source, called), _object_of(called)
        given = node.child_by_field_name("arguments")
        arguments = _operands(given) if given is not None and given.type == "arguments" else []
        first = arguments[0] if arguments else None
        if name == "cwd":
            return ["."]
        if _is_loader(self._source, called) or _resolves(self._source, node):
            return self._beside(first, depth)
        if name in _JOINS_PATHS and of is not None and (of.type == "array" or len(arguments) < 2):
            separators = self._values(first, depth) if first is not None else [","]
            lists = self._lists(of, depth)
            if _member_name(self._source, of) not in ("path", "posix", "win32"):
                return [separator.join(words) for separator in separators[:1] for words in lists]
        if name in _JOINS_PATHS and arguments:
            return self._joined([self._values(part, depth) for part in arguments], "/")
        if name == "dirname":
            return [posixpath.dirname(text) or "." for text in self._values(first, depth)]
        if name == "concat":
            return self._joined([self._values(part, depth) for part in (of, *arguments)])
        if name == "stringify":
            return [f'"{text}"' for text in self._values(first, depth)]
        if name in ("from", "atob") and first is not None:
            encoding = "base64"
            if name == "from":
                encoding = (self._values(arguments[1], depth) if arguments[1:] else [""])[0]
            texts = self._values(first, depth)
            return [
                _decoded(text, encoding) if encoding in _IN_ENCODINGS else text for text in texts
            ]
        if name == "replace" and len(arguments) > 1 and of is not None:
            old, new = (self._values(part, depth)[0] for part in arguments[:2])
            return [text.replace(old, new, 1) for text in self._values(of, depth)]
        if returned := self._returned.get(self._name_of(called)):
            return [text for part in returned[:_MAX_CHOICES] for text in self._values(part, depth)]
        if name in _SAME_TEXT:
            return self._values(
                first if of is None or first is not None and name != "toString" else of, depth
            )
        return []


def _leads_to_list(node: Node | None) -> bool:
    node = _unwrap(node)
    return node is not None and node.type not in ("string", "template_string", "number")


def _key_text(source: bytes, key: Node | None) -> str:
    if key is None:
        return ""
    if key.type in ("property_identifier", *_NAME_TYPES):
        return _name(source, key)
    if key.type == "computed_property_name":
        key = next(iter(_operands(key)), None)
    return _string_value(source, key) or ""


def _decoded(text: str, encoding: str) -> str:
    try:
        if encoding == "hex":
            return bytes.fromhex(text).decode("utf-8", "replace")
        padded = text.replace("-", "+").replace("_", "/") + "=" * (-len(text) % 4)
        return base64.b64decode(padded).decode("utf-8", "replace")
    except ValueError:
        return UNKNOWN


def _looks_up_environment(source: bytes, node: Node) -> bool:
    """``process[name]`` in a file that has the text "env", and ``Reflect.get(process, "env")``."""
    if node.type == "call_expression":
        given = node.child_by_field_name("arguments")
        given = _operands(given) if given is not None else []
        return (
            len(given) == 2
            and _string_value(source, given[1]) == "env"
            and _object_name(source, given[0]) == _PROCESS
        )
    return (
        node.type == "subscript_expression"
        and _member_name(source, node) is None
        and node.child_by_field_name("index").type != "number"
        and _object_name(source, _object_of(node)) == _PROCESS
        and _NAMES_ENV_RE.search(source) is not None
    )


def _variable_of(name: str, function: int) -> str:
    return f"{name} in {function}"


def _argument(which: int | str, function: str) -> str:
    return f"{_ARGUMENT}{which} of {function}"


def _result(node: int) -> str:
    """What the function or call with this number gives."""
    return f"result {node}"


def _parameters(function: Node) -> list[Node]:
    """Without the types of TypeScript."""
    given = function.child_by_field_name("parameters")
    only = function.child_by_field_name("parameter")  # name => name.length
    parts = _operands(given) if given is not None else [only] if only is not None else []
    return [part.child_by_field_name("pattern") or part for part in parts]


def _constructor(node: Node) -> Node | None:
    return node.child_by_field_name("constructor")


def _takes_environment(source: bytes, node: Node) -> bool:
    """``const { env } = process`` and ``import { env } from "process"``"""
    if node.type == "import_statement":
        module = _loaded_name(source, node)
        return module in ("process", "node:process") and "env" in _imported_names(source, node)
    if node.type != "variable_declarator":
        return False
    pattern = node.child_by_field_name("name")
    return (
        pattern.type == "object_pattern"
        and _object_name(source, node.child_by_field_name("value")) == "process"
        and "env" in _taken_names(source, pattern)
    )


def _text_of(source: bytes, node: Node) -> str | None:
    """The text of a string or template, with "/" for what only shows at run time."""
    if node.type not in ("string", "template_string"):
        return None
    if node.type == "template_string" and any(
        child.type == "template_substitution" for child in node.children
    ):
        parts = (
            "/" if child.type == "template_substitution" else node_text(source, child)
            for child in node.children
            if child.is_named
        )
        return decode_escapes("".join(parts))
    return _literal_value(source, node)


def _is_sum(node: Node) -> bool:
    return node.type == "binary_expression" and node.child_by_field_name("operator").type == "+"


def _joined_texts(source: bytes, node: Node, around: _Around, called: str | None) -> Iterator[str]:
    """The paths and commands that an expression can put together from the strings in it.

    ``join(home, ".aws", "credentials")``, ``home + sep + ".aws"`` and ``["gh", "auth", "token"]``.
    What only shows at run time counts as a "/", which is what paths have between their parts.
    """
    kind = node.type
    if kind == "template_string":
        if node.named_child_count > 1:
            yield _text_of(source, node) or ""
        return
    if kind == "binary_expression":
        if not _is_sum(node) or (around is not None and _is_sum(around[0])):
            return  # the whole sum shows more than the part of it
        parts = []
        while _is_sum(node):
            parts.append(node.child_by_field_name("right"))
            node = node.child_by_field_name("left")
        texts = [_text_of(source, part) for part in (node, *reversed(parts))]
        if any(texts):
            yield "".join("/" if text is None else text for text in texts)
        return
    if kind == "call_expression":
        node_arguments = node.child_by_field_name("arguments")
        given = _operands(node_arguments) if node_arguments is not None else []
        if len(given) < 2 or node_arguments.type != "arguments":
            return
        if given[1].type == "array" and (program := _text_of(source, given[0])):
            words = [_text_of(source, part) or "" for part in _operands(given[1])]
            yield " ".join([program, *words])
        least = 1 if called in _JOINS_PATHS else 2
    elif kind == "array":
        given, least = _operands(node), 2
    else:
        return
    texts = [_text_of(source, part) for part in given]
    if len(texts) - texts.count(None) >= least:
        yield "/".join(text or "" for text in texts)
        if kind == "array":
            yield " ".join(text or "" for text in texts)


def _loaded_name(source: bytes, statement: Node) -> str | None:
    """What an import or export loads. "import type" and "export type" load nothing."""
    if any(child.type == "type" for child in statement.children[:2]):
        return None
    given = statement.child_by_field_name("source")
    if given is None:  # import x = require("x")
        clauses = (c for c in statement.children if c.type == "import_require_clause")
        given = next((c.child_by_field_name("source") for c in clauses), None)
    return _string_value(source, given)


def _imported_names(source: bytes, statement: Node) -> list[str | None]:
    """What an import takes from a module, by the names in that module."""
    kinds = {c.type for c in statement.children}
    if kinds & {"import_require_clause", "*", "namespace_export"}:
        return [None]
    clause = next((c for c in statement.children if c.type == "import_clause"), None)
    names: list[str | None] = []
    for part in statement.children:
        if part.type == "export_clause":
            names += [
                _member_name(source, given) or _string_value(source, given)
                for c in part.children
                if (given := c.child_by_field_name("name")) is not None
            ]
    for part in clause.children if clause is not None else ():
        if part.type == "named_imports":
            names += [
                _member_name(source, given) or _string_value(source, given)
                for c in part.children
                if c.type == "import_specifier"
                and not any(k.type == "type" for k in c.children)
                and (given := c.child_by_field_name("name")) is not None
            ]
        elif part.is_named:
            names.append(None)
    return names


def _taken_names(source: bytes, pattern: Node) -> list[str | None]:
    """The names that ``const { a, b: c } = x`` takes from x."""
    names: list[str | None] = []
    for part in _operands(pattern):
        if part.type == "object_assignment_pattern":  # { a = 1 }
            part = part.child_by_field_name("left")
        if part.type == "pair_pattern":
            names.append(_key_name(source, part))
        elif part.type == "rest_pattern":
            names.append(None)
        else:
            names.append(_name(source, part))
    return names


def _check_call(
    source: bytes, node: Node, around: _Around, add, add_module, add_unknown, add_with, compiled
) -> None:
    function = _unwrap(_callee(node))
    if function is None:
        return
    if _is_loader(source, function):
        given = _unwrap(_first_argument(node))
        if given is not None and given.type == "call_expression" and _resolves(source, given):
            given = _first_argument(given)
        module = _string_value(source, given)
        if module is not None:
            add_module(module, node, function.type == "import")
            return
        loader = _loader_name(source, function)
        # Other libraries have a private method of that name.
        if loader != "_load" or _object_of(function).type != "this":
            add_unknown(node, given, loader)
    name = _member_name(source, function)
    if name == "fork" and _string_value(source, _first_argument(node)) is None:
        add_unknown(node, _first_argument(node), name)
    target = _object_name(source, _object_of(function))
    if _makes_functions(source, name, function, name == "constructor" and _is_called(node, around)):
        compiled(node, -1)
    elif name in _VM_RUNNERS and target == "vm":
        compiled(node, 0, name)
    elif name == "_compile" and _object_of(function) is not None:
        if _object_of(function).type != "this":  # template engines have a method of that name
            compiled(node, 0, name)
    elif name in _VM_RUNNERS:
        add_with(name, node)
    elif name in ("binding", "_linkedBinding") and target == "process":
        module = _BINDING_MODULES.get(_string_value(source, _first_argument(node)) or "")
        if module:
            add(KIND_MODULE, node, module)
    elif name == "register":  # of the module "module": runs a file that changes what is loaded
        value = _string_value(source, _first_argument(node))
        if value is not None and is_relative_specifier(value):
            add_module(value, node)
    elif target == "os" and name:
        add(KIND_OS_CALL, node, name)
    elif target == "Buffer" and name == "from":
        add(KIND_BUFFER, node)
    else:
        _check_arguments(source, node, add, add_module)


def _is_called(node: Node, around: _Around) -> bool:
    """Whether it is the function of a call, also in parentheses."""
    while around is not None and around[0].type == "parenthesized_expression":
        node, around = around
    return around is not None and around[0].child_by_field_name("function") == node


def _handed_on_as(source: bytes, name: str, node: Node, around: _Around) -> str | None:
    """The kind of observation for a use of what makes functions or loads modules as a value."""
    if around is None or not _is_handed_on(source, node, around):
        return None
    parent, further = around
    if parent.type == "ERROR":  # the parser did not get along, so the text is searched as well
        return None
    to = parent.child_by_field_name("name") or parent.child_by_field_name("left")
    if to is not None and to.type == "identifier" and parent.type in _GIVES_NAMES:
        return None  # followed by that name
    if name != "Function":
        return KIND_DYNAMIC_NAME
    # Lists of types and descriptions of properties hold it as well, such as { type: Function }.
    outside = further[0].type if further is not None else ""
    is_type = parent.type == "pair" or (
        parent.type == "array" and outside in ("pair", "arguments", "array", "variable_declarator")
    )
    if is_type and outside == "variable_declarator":
        is_type = further[0].child_by_field_name("name").type == "identifier"
    if parent.type == "arguments" and further is not None:
        is_type = _member_name(source, _callee(further[0])) in ("__metadata", "_ts_metadata")
    return KIND_DYNAMIC_NAME if is_type else KIND_DYNAMIC_FUNCTION


def _check_member(source: bytes, node: Node, around: _Around, name: str, add, add_with) -> None:
    """Parts of objects that start programs or run code, also if they are not called right here."""
    of = _object_of(node)
    parent = around[0] if around is not None else None
    is_called = _is_called(node, around)
    if name in _STARTERS or (name == "dlopen" and _object_name(source, of) == "process"):
        add(KIND_MODULE, node, "child_process")
    elif name == "_compile":
        if of is not None and of.type != "this" and not is_called:
            add(KIND_DYNAMIC_FUNCTION, node, name)
    elif name == "constructor":
        of_class = _object_name(source, of) == "Function.prototype"
        if (of_class or _is_function(source, of)) and not is_called:
            add(KIND_DYNAMIC_FUNCTION, node, name)
    elif name in _FINDS_FILES:
        add(KIND_DYNAMIC_NAME, node, name)
    elif name == "registerHooks":
        add(KIND_DYNAMIC_FUNCTION, node, name)
    elif name in ("call", "apply", "bind") and is_called:  # Function.call(null, code)
        if _object_name(source, of) == "Function":
            add(KIND_DYNAMIC_FUNCTION, node, "Function")
        elif (loader := _member_name(source, of)) in _HANDS_ON_LOADER:
            add(KIND_DYNAMIC_NAME, node, loader)
    # What runs a file, by the end of its name. Code can call an entry of this table for any file,
    # or add one, so that files of any name are run.
    elif parent is not None and _object_of(parent) == node:
        if name == "_extensions":
            if _is_module_class(source, of):
                add(KIND_DYNAMIC_FUNCTION, node, "extensions")
            else:
                add_with(name, node)
        elif name == "extensions" and _object_name(source, of) == "require":
            add(KIND_DYNAMIC_FUNCTION, node, name)


def _check_what_runs(source: bytes, node: Node, add, add_with, starts_program: Set[str]) -> None:
    """Calls that run something from another computer."""
    function = _unwrap(_callee(node))
    name = _member_name(source, function)
    if name is None:
        return
    if _runs_eval(source, name, function) or _makes_functions(source, name, function, False):
        if _is_received(source, _last_argument(node)):
            add(KIND_RECEIVED_CODE, node, name)
    elif name in starts_program:
        texts = list(_command_texts(source, node))
        if any(map(download_commands, texts)):
            add(KIND_REMOTE_COMMAND, node, name)
        if any(map(lists_variables, texts)):
            add_with(name, node, _FORKS, KIND_ALL_VARIABLES)


def _is_output(source: bytes, node: Node | None, around: _Around) -> bool:
    """Whether it is the output of a program, as in ``a.stdout.pipe(b.stdin)``.

    That is what a shell does for "a | b". The output can also have a name, if a constant right
    before the call gives it that.
    """
    node = _unwrap(node)
    if node is not None and node.type == "identifier":
        node = _constant_before(source, _name(source, node), around)
    return _member_name(source, node) in _OUTPUTS and _object_of(node) is not None


def _constant_before(source: bytes, name: str, around: _Around) -> Node | None:
    """The value of a constant from one of the last few statements of the same block."""
    statement = None
    while around is not None and around[0].type not in ("statement_block", "program"):
        statement, around = around
    for _ in range(_MAX_STATEMENTS_BACK):
        statement = statement.prev_named_sibling if statement is not None else None
        if statement is None:
            return None
        if statement.type != "lexical_declaration" or statement.child(0).type != "const":
            continue
        for declared in statement.named_children[:_MAX_STATEMENTS_BACK]:
            given = declared.child_by_field_name("name")
            if given is not None and _name(source, given) == name:
                return _unwrap(declared.child_by_field_name("value"))
    return None


def _check_arguments(source: bytes, call: Node, add, add_module) -> None:
    """Find a loader under another name, such as ``r('child_process')``.

    Only the first and the last argument can be the name, also of ``r.call(null, 'child_process')``.
    """
    arguments = call.child_by_field_name("arguments")
    if arguments is None or arguments.named_child_count == 0:
        return
    given = _operands(arguments)
    if (  # Reflect.get(globalThis, "eval")
        len(given) > 1
        and _string_value(source, given[1]) in ("eval", "Function")
        and _object_name(source, given[0]) in _GLOBAL_OBJECTS
    ):
        add(KIND_DYNAMIC_FUNCTION, call, "globalThis")
    for node in {n.id: n for n in (*given[:1], *given[-1:])}.values():
        for wrapper in ("spread_element", "array"):
            if node is not None and node.type == wrapper:
                node = next(iter(_operands(node)), None)
        value = _string_value(source, node)
        if value in _ONLY_MODULE_NAMES:
            add_module(value, call)
        elif value in _BINDING_MODULES and "_" in value:  # nothing else has a name like that
            add(KIND_MODULE, call, _BINDING_MODULES[value])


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
    result.add_places(value, line, excerpt)
    if value in SECRET_VARIABLES:
        result.add(KIND_SECRET_VARIABLE, line, excerpt, value)
    if has_fetch_command(value) or has_send_command(value):
        result.add_with(_FORKS, line, excerpt, KIND_NETWORK_CALL)
    if _SHELL_RE.fullmatch(value):
        result.names_shell = True


# Regex pass, for files too large for a tree. It cannot tell code from comments.
# What can stand between the name of a function and "(": "?.", and in TypeScript "!", "<T>" and
# the rest of "(require as T)".
_CALLED = r"\s*+(?:!\s*+|\?\.\s*+|as\s++\w++\s*+\)\s*+)?+(?:<[^<>()]*+>\s*+)?+"
_REQUIRE_RE = re.compile(
    rf"""\b(?:require|import|_load|getBuiltinModule){_CALLED}"""
    rf"""\((?:\s|{_COMMENT})*+['"`]([^'"`\n]++)['"`]"""
    r"""|\b(?:from|import)\s*['"]([^'"\n]++)['"]"""
)
# The same with a name that is not a constant. A definition, function require(x), is no call.
_UNKNOWN_NAME_RE = re.compile(
    r"(?<!function )\b(require|import|(?<!this\.)_load|getBuiltinModule|fork|new\s+Worker)"
    rf"{_CALLED}"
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
# Function('return this') only gives the global object; bundles are full of it.
_NOT_THE_IDIOM = r"""(?!\s*+['"`]return this;?['"`]\s*+\))"""
_GLOBAL_OBJECT = r"\b(?:globalThis|global|window|self)\s*+(?:!\s*+)?+(?:<[^<>()]*+>\s*+)?+"
_REGEX_CHECKS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (KIND_ENV, re.compile(r"\bprocess\s*(?:\.\s*env\b|\[\s*['\"`]env['\"`]\s*\])")),
    (
        KIND_EVAL,
        re.compile(
            rf"\beval{_CALLED}\(|{_GLOBAL_OBJECT}(?:\?\s*)?\.\s*eval\b|"
            r"\[\s*['\"`]eval['\"`]\s*\]"
        ),
    ),
    (
        KIND_DYNAMIC_FUNCTION,
        re.compile(
            rf"(?<!function )(?<![\w$])Function{_CALLED}\({_NOT_THE_IDIOM}|"
            r"\bvm\s*\.\s*runIn\w*Context\b|"
            r"\.\s*constructor\s*\.\s*constructor\s*\(|"
            r"\[\s*['\"`]Function['\"`]\s*\]\s*\(|"
            rf"{_GLOBAL_OBJECT}\[\s*['\"`]Function['\"`]\s*\]"
        ),
    ),
    (KIND_BUFFER, re.compile(r"\bBuffer\s*\.\s*from\s*\(|\bnew\s+Buffer\s*\(")),
    (KIND_MANGLED, re.compile(r"\b_0x(?![0-9a-fA-F]++n\b)[0-9a-fA-F]")),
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


# What Node and Bun have under names that nothing else has.
_SECRET_VARIABLE_RE = re.compile(rf"\b(?:{'|'.join(sorted(SECRET_VARIABLES))})\b")
_LOOKS_UP_VARIABLE_RE = re.compile(r"\bprocess\s*+\.\s*+env\s*+\[\s*+(?!['\"`\s])")
_NODE_CHECKS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        KIND_NETWORK_CALL,
        "fetch",
        re.compile(
            r"(?<![\w$.])fetch\s*+\(|\b(?:globalThis|global|window|self)\s*+\.\s*+fetch\b"
            r"|\bsendBeacon\b|\bnew\s++(?:XMLHttpRequest|WebSocket|EventSource)\b"
        ),
    ),
    (
        KIND_ALL_VARIABLES,
        "",
        re.compile(
            r"\b(?:stringify|inspect|entries|values|post|send)\s*+\(\s*+process\s*+\.\s*+env"
            r"\s*+[,)]"
        ),
    ),
    (
        KIND_ALL_VARIABLES,
        "keys",
        re.compile(
            r"\bkeys\s*+\(\s*+process\s*+\.\s*+env\s*+[,)]|\bin\s++process\s*+\.\s*+env\s*+\)"
        ),
    ),
    (
        KIND_MODULE,
        "child_process",
        re.compile(r"\bexecve\b|\bsetup(?:Primary|Master)\b|\bprocess\s*+\.\s*+dlopen\b"),
    ),
    (
        KIND_DYNAMIC_NAME,
        "",
        re.compile(
            r"\b(?:_resolveFilename|_findPath|_pathCache|runMain)\b"
            r"|(?:[(\[]|(?<![=!])=)\s*+(?:require|getBuiltinModule)\s*+(?:[\],;)]|$)"
        ),
    ),
    (
        KIND_DYNAMIC_FUNCTION,
        "",
        re.compile(
            r"(?<!\bthis)\.\s*+_compile\b|\bmodule\s*+\.\s*+constructor\b|\bregisterHooks\b"
            # Function is handed on: (Function), [Function][0], x = Function, extends Function.
            r"|\(\s*+Function\s*+[,)]|\[\s*+Function\s*+\]\s*+\[|(?<![=!])=\s*+Function\s*+(?:[;,)]|$)"
            r"|\bFunction\s*+\.\s*+(?:call|apply|bind)\s*+\("
            r"|\bclass\s++(?:[\w$]++\s++)?+extends\s++Function\b"
            r"|\brequire\s*+\.\s*+extensions\b"
        ),
    ),
)
_WITH_MODULE_CHECKS = (
    ("vm", re.compile(r"\brunIn(?:This|New)?Context\b|\bcompileFunction\b|\bSourceTextModule\b")),
    (
        "module",
        re.compile(r"\b_extensions\s*+\[|\bnew\s++(?!WebAssembly\b)(?:\w++\s*+\.\s*+)?+Module\b"),
    ),
    ("inspector", re.compile(r"\bRuntime\.(?:evaluate|compileScript)\b")),
)
# "import { a } from 'bun'" shows what is taken. These start programs.
_BUN_STARTER_RE = re.compile(r"\{[^{}]*(?:\$|\bspawn|\bcron\b|\bTerminal\b)")
# In the function that a comment chooses for JSX: more than a name, or one that runs text.
_NO_PLAIN_NAME_RE = re.compile(r"[(\[\\]|\b(?:eval|Function|require)\b")
# The same for what only Bun has: "Bun.", also as "Bun?.", "Bun!." and "Bun<T>.".
_OF_BUN = r"\bBun\s*+(?:[!)]\s*+|<[^<>()]*+>\s*+)*+(?:\?\s*+)?+\.\s*+"
_BUN_CHECKS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        KIND_MODULE,
        "child_process",
        re.compile(rf"{_OF_BUN}(?:\$|spawn|cron\b|Terminal\b|openInEditor\b)|['\"`]bun:ffi\b"),
    ),
    (
        KIND_MODULE,
        "net",
        re.compile(rf"{_OF_BUN}(?:connect|listen|redis|RedisClient|sql|SQL|postgres)\b"),
    ),
    (KIND_SENSITIVE_PATH, "Bun.secrets", re.compile(rf"{_OF_BUN}secrets\b")),
    (KIND_CREDENTIALS, KEYCHAIN, re.compile(rf"{_OF_BUN}secrets\b")),
    (KIND_ENV, "", re.compile(rf"(?:{_OF_BUN}|\bimport\s*+\.\s*+meta\s*+\.\s*+)env\b")),
    (KIND_DYNAMIC_FUNCTION, "", re.compile(rf"{_OF_BUN}plugin\b|\bShadowRealm\b")),
)


def _analyse_regex(result: FileAnalysis, source: str, deadline: Deadline, for_bun: bool) -> None:
    for row, line in enumerate(in_time(_as_node_reads(source).split("\n"), deadline)):
        excerpt = line.strip()[:EXCERPT_CHARS]
        # Escaped letters are decoded for the names only: in strings, they are evidence.
        code = _ESCAPED_ASCII_RE.sub(lambda m: _unescape(m.group()), line)
        takes_bun = False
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
            takes_bun = takes_bun or (for_bun and name == "bun")
            if (
                for_bun
                and _GIVEN_TYPE_RE.match(code, match.end())
                and not _DATA_TYPE_RE.match(code, match.end())
            ):
                result.run_as_code.add(name)
        if takes_bun and ("{" not in code or _BUN_STARTER_RE.search(code)):
            result.add(KIND_MODULE, row + 1, excerpt, "child_process")
        for match in in_time(_UNKNOWN_NAME_RE.finditer(code), deadline):
            result.add(KIND_DYNAMIC_NAME, row + 1, excerpt, match.group(1).split()[-1])
        for kind, pattern in _REGEX_CHECKS:
            if pattern.search(code):
                result.add(kind, row + 1, excerpt)
        for module, pattern in _WITH_MODULE_CHECKS:
            if pattern.search(code):
                result.add_with(module, row + 1, excerpt)
        for kind, detail, pattern in (*_NODE_CHECKS, *(_BUN_CHECKS if for_bun else ())):
            if pattern.search(code):
                result.add(kind, row + 1, excerpt, detail)
        for match in in_time(_JSX_PRAGMA_RE.finditer(line), deadline) if for_bun else ():
            if match.group(1) == "ImportSource":
                for module in _JSX_MODULES:
                    result.add_specifier(match.group(2) + module)
            elif _NO_PLAIN_NAME_RE.search(match.group(2)):
                result.add(KIND_DYNAMIC_FUNCTION, row + 1, excerpt, "JSX")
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
        result.add_places(line, row + 1, excerpt)
        if len(parts := list(in_time(_string_literals(line), deadline))) > 1:
            result.add_places("/".join(parts), row + 1, excerpt)
        if _LOOKS_UP_VARIABLE_RE.search(code):
            result.looks_up_variables = True
        for match in in_time(_SECRET_VARIABLE_RE.finditer(code), deadline):
            result.add(KIND_SECRET_VARIABLE, row + 1, excerpt, match.group())
