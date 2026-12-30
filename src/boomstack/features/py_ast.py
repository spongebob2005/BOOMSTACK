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

import gc
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field

import tree_sitter_python
from tree_sitter import Language, Node

from ..deadline import NO_DEADLINE, Deadline, OutOfTime
from .encoded import encoded_payload, hides_text_in_escapes
from .known_places import PLACE_CAPABILITIES
from .pickles import OWN_PICKLE, HasModule
from .py_flow import CALLED, CALLED_EMPTY, ITEM, RELATIVE, Chain, NameFlow, Use
from .py_lookups import Lookups, name_of, places_in_text, positions, signs_in_text
from .py_names import CAPABILITIES, plain_name
from .py_outline import TOP, Decorated, Outline
from .py_paths import JOINING, MAX_PATH_CHARS, FileRun
from .py_patterns import find_names
from .py_source import read_source
from .py_strings import PythonCode, decode_escapes, is_sum, operands_of, telling_words
from .schema import (
    KIND_PY_DYNAMIC_CODE,
    KIND_PY_DYNAMIC_NAME,
    KIND_PY_ESCAPED_TEXT,
    KIND_PY_FETCH_COMMAND,
    KIND_PY_HIDDEN_NAME,
    KIND_PY_IMPORT,
    KIND_PY_NAME,
    KIND_PY_PAYLOAD,
    KIND_PY_REMOTE_CODE,
    KIND_PY_STARTUP_NAME,
    KIND_SECRET_VARIABLE,
    Capability,
    Observation,
)
from .syntax_tree import STEPS_PER_CHECK, Excerpts, SourceParser, in_time, node_text

# Enough to show a behaviour without storing every use of a name.
MAX_OBSERVATIONS_PER_DETAIL = 5
# Beyond this, only what has not been seen in the file yet is still given.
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
# Methods that put what they are given into the object they belong to.
_ADDING_METHODS = frozenset(
    {"append", "appendleft", "extend", "insert", "add", "update", "write", "writelines", "put"}
)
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
_MAX_REPEATS = 10_000  # rows that run a text which another one has run before

# Names that no one can tell apart: hexadecimal numbers, and long rows of similar letters.
_MANGLED_RE = re.compile(
    r"_0x[0-9a-fA-F]{3,}|(?=.*O)(?=.*0)[O0o_]{8,}|(?=.*l)(?=.*[I1])[Il1i_]{8,}|_{6,}"
)
# The examples in a documentation string, which "doctest" runs.
_RUNS_EXAMPLES_RE = re.compile(
    r"testmod|run_docstring_examples|DocTest(?:Suite|Finder|Parser)|testsource|debug_src"
)
_EXAMPLE_RE = re.compile(r"^[ \t]*+(?:>>>|\.\.\.) ?(.*+)$", re.MULTILINE)
# Functions that call what they are given, now or soon.
_CALLS_WHAT_IT_IS_GIVEN = frozenset(
    {"Thread", "Timer", "Process", "start_new_thread", "submit", "map", "apply", "apply_async"}
    | {"run_in_executor", "to_thread", "call_soon", "call_later", "partial", "run"}
)
_AT_EXIT = (("atexit", "register"), ("register",))
# These make a client that contacts nobody before one of its methods is called.
_MAKES_CLIENT = frozenset(
    {"Session", "session", "Client", "AsyncClient", "ClientSession", "PoolManager", "ProxyManager"}
    | {"HTTPConnection", "HTTPSConnection", "HTTPConnectionPool", "HTTPSConnectionPool"}
)
# What sends something with one, on whatever object, or can look that up by its name.
_USES_CLIENT = frozenset(
    {".request", ".get", ".post", ".put", ".patch", ".delete", ".head", ".options", ".send"}
    | {".stream", ".urlopen", ".connect", ".ws_connect", ".endheaders", ".request_encode_url"}
    | {".request_encode_body", "._request", "._send_request", "._make_request"}
    | {"getattr", "vars", "methodcaller", "attrgetter", ".methodcaller", ".attrgetter"}
    | {".__getattribute__", ".__dict__", "getattr_static", ".getattr_static"}
)
# Code with one of these can get at what a type names, and call it.
_USES_TYPES_RE = re.compile(
    r"__annotations__|get_annotations|get_type_hints|signature|getfullargspec"
    r"|__class_getitem__|__getitem__|__r?or__"
)
# What a type is written with. Anything else in its place can also call what it names.
_PARTS_OF_TYPES = frozenset(
    {"identifier", "attribute", "generic_type", "type_parameter", "subscript", "binary_operator"}
    | {"union_type", "member_type", "list", "tuple", "parenthesized_expression", "string"}
    | {"concatenated_string", "none", "ellipsis", "integer", "true", "false"}
)
# Hardly any text but code says this, whoever runs it.
_IS_MAIN_RE = re.compile(r"""__name__==(["'])__main__\1|(["'])__main__\2==__name__""")
_MAX_CONDITION_CHARS = 100
_MAX_WORDS = 20  # of a list that can be a command or a path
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
# A program that does one of these can run a file that it names.
_CAN_RUN = frozenset({Capability.PROCESS, Capability.DYNAMIC_CODE})
_DYNAMIC = frozenset({Capability.DYNAMIC_NAME, Capability.DYNAMIC_CODE})
# These run code only if somebody has put it into the data. Pickling something and loading it again
# is common in tests, in one line.
_LOADS_DATA_RE = re.compile(r"_?c?pickle\b|shelve\b", re.IGNORECASE)
_LOADS_PICKLE_RE = re.compile(r"(?:_|c|cloud)?pickle\.")
# What runs something, and what gets it from elsewhere.
_REMOTE = (
    (Capability.DYNAMIC_CODE, Capability.NETWORK),
    (Capability.PROCESS, Capability.REMOTE_COMMAND),
)
# "curl" is also a licence, a function in mathematics and a word that syntax highlighters list.
_WORD_RE = re.compile(r"""[A-Za-z]{0,2}(["'])\w+\1""")
_CHANGES_PATH_RE = re.compile(
    r"\bsys\s*+\.\s*+path\s*+[.\[=+]|\bfrom\s++sys\s++import\b[^\n]*\bpath\b"
    r"|\baddsitedir\b|\baddpackage\b|\bzipimport\b|\bpath_hooks\b|\bmeta_path\b|\b__path__\b"
)
_MODULE_FOLDER_RE = re.compile(
    r"site[-_]packages|getsitepackages|getusersitepackages|USER_SITE|dist-packages|purelib|platlib"
    r"|install_lib|install_dir"
)
_QUOTED_RE = re.compile(r"'([^'\n]*+)'|\"([^\"\n]*+)\"")
_CONSTANTS = frozenset({"concatenated_string", "integer", "float", "true", "false", "none"})
_KINDS_WITH_NAMES = frozenset(
    {KIND_PY_IMPORT, KIND_PY_NAME, KIND_PY_HIDDEN_NAME, *_NAME_KINDS.values()}
    | {KIND_SECRET_VARIABLE, *PLACE_CAPABILITIES}
)
# How many different ones a file has matters.
_KINDS_OF_SECRETS = frozenset({KIND_SECRET_VARIABLE, *PLACE_CAPABILITIES})


@dataclass(slots=True)
class PythonAnalysis:
    path: str
    method: str  # "ast" or "regex"
    had_errors: bool = False  # the tree may take code for something else
    # The encoding the file names, if the text could not be read in it: what was analysed may
    # then not be the code that runs.
    unread_encoding: str = ""
    observations: list[Observation] = field(default_factory=list)
    # Some of its blocks do more than the observations show, as those are limited in number.
    is_cut: bool = False
    outline: Outline = field(default_factory=Outline)
    # Blocks that look something up, or run something, that only shows at run time.
    open_blocks: frozenset[int] = frozenset()
    # Rows that name something for the network and call nothing, as "Server = socket.socket" does.
    only_name: frozenset[int] = frozenset()
    # Rows that only make a client, as "session = requests.Session()" does.
    makes_client: frozenset[int] = frozenset()
    # Calls that run a file of the package. Whoever has the package checks that the file is there
    # and what it does; if not, ``leave_unread`` reports the call.
    file_runs: list[FileRun] = field(default_factory=list)
    can_run_files: bool = False
    changes_path: bool = False  # it can add folders or archives to those modules are loaded from
    knows_module_folder: bool = False  # it can find out where packages are installed
    named_files: frozenset[str] = frozenset()  # strings that can name a file, if either is true
    build_tools: Mapping[str, set[int]] = field(default_factory=dict)  # started, with the rows
    shell_scripts: frozenset[str] = frozenset()  # paths that are given to a shell
    started_files: frozenset[str] = frozenset()  # paths that are started like a program
    _unread_runs: int = 0
    _found: dict[tuple[str, int, str], tuple[str, Capability]] = field(default_factory=dict)

    @property
    def uncertain(self) -> bool:
        """Whether the tree may not show all that the file does."""
        return self.had_errors or self.method == "regex" or bool(self.unread_encoding)

    def can_use_client(self, blocks: Iterable[int]) -> bool:
        """Whether one of the blocks uses what a client has for sending, on whatever object."""
        outline = self.outline
        return any(
            block in self.open_blocks
            or not _USES_CLIENT.isdisjoint(outline.used_in(block))
            or not _USES_CLIENT.isdisjoint(outline.given_names_in(block))
            for block in blocks
        ) or any(source in _USES_CLIENT for given in outline.shared.values() for _, source in given)

    def add(self, kind: str, row: int, excerpt: str, detail: str, capability: Capability) -> None:
        self._found.setdefault((kind, row, detail), (excerpt, capability))

    def found_at(self) -> set[tuple[str, int]]:
        return {(kind, row) for kind, row, _ in self._found}

    def leave_unread(self, run: FileRun) -> None:
        """The file that ``run`` names is not one that was analysed."""
        capability = Capability.DYNAMIC_CODE
        block = self.outline.block_of(run.line - 1)
        self._unread_runs += 1
        if self._unread_runs > MAX_OBSERVATIONS_PER_DETAIL and block in self.open_blocks:
            return
        self.open_blocks |= {block}
        if self._unread_runs > MAX_OBSERVATIONS_PER_FILE:
            self.is_cut = True
            return
        self.observations.append(
            Observation(
                _NAME_KINDS[capability],
                self.path,
                run.line,
                run.excerpt,
                detail=run.function,
                capability=capability,
            )
        )

    def close(self) -> None:
        """Turn what was found into observations.

        Those in code that runs when the file is loaded are counted apart from the others, and every
        block shows each kind of thing that it does at least once. If not, ways to run a command in
        functions that nobody calls could keep the one that matters out of the report.
        """
        self._find_remote_code()
        self._drop_own_pickles()
        if not self.knows_module_folder:
            for key in [key for key in self._found if key[0] == KIND_PY_STARTUP_NAME]:
                del self._found[key]
        # The names of variables are also in texts about them.
        if not any(found is Capability.ENVIRONMENT for _, found in self._found.values()):
            for key in [key for key in self._found if key[0] == KIND_SECRET_VARIABLE]:
                del self._found[key]
        counts: dict[tuple[str, str, bool], int] = {}
        # What makes a difference to the findings: to import a module is less than to use it.
        shown: set[tuple[int, tuple[str, Capability, str]]] = set()
        sightings: set[tuple[str, Capability, str]] = set()
        for (kind, row, detail), (excerpt, capability) in sorted(
            self._found.items(), key=lambda item: item[0][1]
        ):
            block = self.outline.block_of(row)
            key = (kind, detail if kind in _KINDS_WITH_NAMES else "", block == TOP)
            count = counts.get(key, 0)
            sighting = (kind, capability, detail if kind in _KINDS_OF_SECRETS else "")
            is_first = (block, sighting) not in shown
            if count >= MAX_OBSERVATIONS_PER_DETAIL and not is_first:
                continue
            if len(self.observations) >= MAX_OBSERVATIONS_PER_FILE and sighting in sightings:
                self.is_cut |= is_first
                continue
            counts[key] = count + 1
            shown.add((block, sighting))
            sightings.add(sighting)
            self.observations.append(
                Observation(kind, self.path, row + 1, excerpt, detail=detail, capability=capability)
            )
        self.open_blocks = frozenset(block for block, (_, found, _) in shown if found in _DYNAMIC)
        if self.method == "ast":
            self.only_name = self.outline.outside_of_calls(
                row
                for (kind, row, _), (_, capability) in self._found.items()
                if kind == KIND_PY_NAME and capability is Capability.NETWORK
            )
            self.makes_client = self.only_name & self.outline.idle_calls
            self.only_name -= self.makes_client
        capabilities = {found for _, found, _ in sightings}
        self.can_run_files = bool(self.file_runs) or not _CAN_RUN.isdisjoint(capabilities)
        if not (self.can_run_files or self.changes_path):
            self.named_files = frozenset()
        self._found.clear()

    def _find_remote_code(self) -> None:
        """One line that both gets something and runs it, such as ``exec(urlopen(u).read())`` or
        ``os.system("curl https://... | sh")``."""
        uses: dict[int, dict[Capability, tuple[str, str]]] = {}
        for (kind, row, detail), (excerpt, capability) in self._found.items():
            if kind != KIND_PY_IMPORT and not _LOADS_DATA_RE.match(detail):
                uses.setdefault(row, {}).setdefault(capability, (detail, excerpt))
        for row, found in uses.items():
            for runs, gets in _REMOTE:
                if runs in found and gets in found:
                    detail, excerpt = found[runs]
                    self.add(KIND_PY_REMOTE_CODE, row, excerpt, detail, Capability.REMOTE_CODE)

    def _drop_own_pickles(self) -> None:
        """Tests keep pickles of older versions of the package, to load them again. That hides
        nothing, unless the file could use a text in the objects as code or as a name."""
        if self.file_runs or self.uncertain:
            return
        for (_, _, detail), (_, capability) in self._found.items():
            if capability in _DYNAMIC and not _LOADS_PICKLE_RE.match(detail):
                return
        for key in [key for key in self._found if key[2] == OWN_PICKLE]:
            del self._found[key]


def analyse_python(
    path: str,
    raw: bytes,
    *,
    use_tree: bool = True,
    deadline: Deadline = NO_DEADLINE,
    has_module: HasModule = lambda name: False,
) -> PythonAnalysis:
    """Analyse the bytes of one file. With ``use_tree`` off, only the pattern pass is made.

    ``has_module`` tells the modules of the package from others.
    """
    source = read_source(raw)
    code = source.text
    excerpts = Excerpts(code)
    signs = {
        "unread_encoding": source.unread_encoding,
        "changes_path": _CHANGES_PATH_RE.search(code) is not None,
        "knows_module_folder": _MODULE_FOLDER_RE.search(code) is not None,
    }
    if use_tree and _parses_in_time(code):
        result = PythonAnalysis(path, "ast", **signs)
        try:
            with suppress(OutOfTime), _collected_afterwards():  # what was found before is kept
                _analyse_tree(result, code, excerpts, deadline, has_module)
                if result.had_errors:
                    _analyse_patterns(result, code, excerpts, deadline)
            result.close()
            return result
        except (RecursionError, MemoryError, ValueError):
            pass
    result = PythonAnalysis(path, "regex", **signs)
    with suppress(OutOfTime):
        _analyse_patterns(result, code, excerpts, deadline)
    result.close()
    return result


@contextmanager
def _collected_afterwards() -> Iterator[None]:
    """Hold back the garbage collector while one file is read.

    Next to everything that is made for a file is needed until its end, so looking for garbage
    before that finds nothing, and takes a tenth of the time of a large package. Collecting right
    after each file keeps the memory of a scan from growing with the number of files.
    """
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        yield
    finally:
        if was_enabled:
            gc.enable()
            gc.collect(1)


def parse_python(code: str, deadline: Deadline) -> PythonCode | None:
    """The tree of a piece of Python, or None if the parser would take too long for it."""
    if not _parses_in_time(code):
        return None
    source = code.encode("utf-8", "replace")
    return PythonCode(source, _PARSER.parse(source, deadline))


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
    known = {
        (row, detail, kind == KIND_PY_IMPORT)
        for kind, row, detail in result._found
        if kind != KIND_PY_REMOTE_CODE
    }
    for name, row, imported in names.sightings(deadline, result.outline.block_of):
        # A use says more than the import, also if both are on one line.
        if (row, name, False) not in known and (row, name, imported) not in known:
            known.add((row, name, imported))
            capability = CAPABILITIES[name]
            kind = KIND_PY_IMPORT if imported else _NAME_KINDS.get(capability, KIND_PY_NAME)
            result.add(kind, row, excerpts[row], name, capability)


def _check_text(
    result: PythonAnalysis, text: str, row: int, excerpts: Excerpts, is_word: bool = False
) -> None:
    for kind, detail, capability in signs_in_text(text):
        if is_word and kind == KIND_PY_FETCH_COMMAND and text.isidentifier():
            continue
        result.add(kind, row, excerpts[row], detail, capability)


def _check_hiding(result: PythonAnalysis, written: str, row: int, excerpts: Excerpts) -> None:
    """Signs of hiding that a string shows, whether or not anything reads it."""
    if hides_text_in_escapes(written):
        result.add(KIND_PY_ESCAPED_TEXT, row, excerpts[row], "", Capability.ESCAPED_TEXT)
    if found := encoded_payload(written):
        result.add(KIND_PY_PAYLOAD, row, excerpts[row], found, Capability.ENCODED_PAYLOAD)


def _analyse_patterns(
    result: PythonAnalysis, code: str, excerpts: Excerpts, deadline: Deadline
) -> None:
    known = result.found_at()
    names = NameFlow(judges_calls=False, keeps_rows=False)
    try:
        find_names(code, names, deadline)
        for row, line in enumerate(in_time(code.split("\n"), deadline)):
            found = PythonAnalysis(result.path, "regex")
            _check_text(found, line, row, excerpts)
            _check_hiding(found, line, row, excerpts)
            if "\\" in line:
                _check_text(found, decode_escapes(line), row, excerpts)
            for (kind, _, detail), (excerpt, capability) in found._found.items():
                if (kind, row) not in known:
                    result.add(kind, row, excerpt, detail, capability)
        quoted = {match[1] or match[2] for match in in_time(_QUOTED_RE.finditer(code), deadline)}
        result.named_files |= {text for text in quoted if text and len(text) <= MAX_PATH_CHARS}
    finally:
        if result.method == "regex":
            for chain in names.chains():
                result.outline.use(chain, 0)
            result.outline.close(names.loads, is_whole=True)
        _add_names(result, names, excerpts, deadline)


def _analyse_tree(
    result: PythonAnalysis,
    code: str,
    excerpts: Excerpts,
    deadline: Deadline,
    has_module: HasModule,
) -> None:
    source = code.encode("utf-8", "replace")
    tree = _PARSER.parse(source, deadline)
    result.had_errors = tree.root_node.has_error
    walk = _Walk(result, code, excerpts, deadline, has_module)
    try:
        whole = PythonCode(source, tree)
        _read_top(result.outline, whole)
        walk.run(whole)
        walk.lookups.resolve()
    finally:
        for chain, row in walk.names.open_lookups():
            result.outline.use_any_of(chain, row)
        for name, value, row in walk.lookups.passed_on:
            result.outline.bind(name, value, row)
        repeats = walk.finish()
        # A tree with errors can have functions in the wrong place, and Python loads no such file.
        result.outline.uses_itself = walk.lookups.uses_own_module
        result.outline.close(walk.names.loads, is_whole=result.had_errors)
        result.named_files = frozenset(walk.lookups.paths.named)
        result.build_tools = walk.lookups.build_tools
        result.shell_scripts = frozenset(walk.lookups.shell_scripts)
        result.started_files = frozenset(walk.lookups.started_files)
        for function, path, row in walk.lookups.file_runs.values():
            result.file_runs.append(FileRun(function, path, row + 1, excerpts[row]))
        _add_names(result, walk.names, excerpts, deadline)
        for (kind, first, detail), (_, capability) in list(result._found.items()):
            for row in repeats.get(first, ()):
                result.add(kind, row, excerpts[row], detail, capability)


class _Walk:
    """One pass over a syntax tree, and over those of the code that the file holds in strings.

    It is iterative, because hostile code can nest far deeper than Python can recurse. An
    expression inside another one, such as the parentheses of ``(a or b).c``, gets a name of its
    own when it is met, so that no part of the tree is gone through again for every level around it.
    """

    def __init__(
        self,
        result: PythonAnalysis,
        text: str,
        excerpts: Excerpts,
        deadline: Deadline,
        has_module: HasModule,
    ) -> None:
        self.result = result
        self.excerpts = excerpts
        self.deadline = deadline
        self.reads_documentation = "__doc__" in text
        self.sets_annotations = "__annotations__" in text
        self._uses_types = _USES_TYPES_RE.search(text) is not None
        self.runs_documentation = _RUNS_EXAMPLES_RE.search(text) is not None
        self.names = NameFlow()
        self.outline = result.outline
        self.lookups = Lookups(
            text,
            self.names,
            self._report,
            self._chain_in,
            self._read_inner,
            self.outline.use,
            self._repeat,
            has_module,
            deadline,
        )
        # Nodes that only say what something is: types, base classes and keys.
        self._not_run: set[int] = set()
        self._declares: set[int] = set()  # those of them that are no keys
        self._opened: set[int] = set()  # what "with" gives a name to
        self._words: set[int] = set()  # strings that are one word of many, or a key and its value
        self._can_be_main = re.search(r"\b__name__\s*+=[^=]", text) is None
        self.strings = self.lookups.strings
        self.decoded = self.lookups.decoded
        self._has_module = has_module
        self._static: set[int] = set()  # methods that do not get the object they belong to
        self.code: PythonCode  # the one that is being walked
        # The id of a node is its address, so no tree may be freed: the nodes of the next one could
        # get the same ids, and with them all that is known by id.
        self._codes: list[PythonCode] = []
        self._how: dict[int, Use] = {}  # by node: how the walk found out it is used
        self._named: set[str] = set()  # expressions that have a name of their own
        self._in_sum: set[int] = set()  # sums that are part of a longer one
        self._inner_texts = 0
        self._inner_chars = 0
        self._repeats: dict[int, set[int]] = {}
        self._has_backticks = False
        self._functions: list[tuple[int, str]] = []  # around a node: where each ends, its name

    def run(self, code: PythonCode) -> None:
        self.code = code
        self._functions.clear()
        self.decoded.start()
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

    def _repeat(self, first: int, row: int) -> None:
        self._repeats.setdefault(first, set()).add(row)

    def finish(self) -> dict[int, set[int]]:
        """Give what was found in a text to every row that runs it, and not only to the first."""
        repeats: dict[int, set[int]] = {}
        count = 0
        for first in self._repeats:
            pending, rows = [first], {first}
            while pending and count < _MAX_REPEATS:
                for row in self._repeats.get(pending.pop(), ()):
                    if row not in rows:
                        rows.add(row)
                        pending.append(row)
                        count += 1
            repeats[first] = rows - {first}
        self.result.is_cut |= count >= _MAX_REPEATS
        self.outline.repeat(repeats)
        for loads in self.names.loads.values():
            for first in loads & repeats.keys():
                loads |= repeats[first]
        return repeats

    def _read_inner(self, text: str, row: int) -> bool | None:
        """Read a string as code of this file: whether it has no errors, None if it is not read."""
        self._inner_texts += 1
        self._inner_chars += len(text)
        if self._inner_texts > _MAX_INNER_TEXTS or self._inner_chars > _MAX_INNER_CHARS:
            return None
        code = parse_python(text, self.deadline)
        if code is None:
            return None
        code.row = row
        before, self._has_backticks = self._has_backticks, False
        self.run(code)
        is_read = not (code.tree.root_node.has_error or self._has_backticks)
        self._has_backticks = before
        return is_read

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
        self._bind(node, target, value := _value_of(node))
        if target is not None and target.type == "identifier" and value is not None:
            self.lookups.collected(self.code.name(target), self.code, value)
            if value.type == "lambda" and (body := value.child_by_field_name("body")):
                self.lookups.gives_back(self.code.name(target), self.code, body)
                self.lookups.defined(self.code.name(target), self.code, value)
        if target is not None and value is not None and value.type == "identifier":
            name = target.child_by_field_name("attribute") or target  # self.data = data
            if name.type == "identifier" and self.lookups.is_parameter(
                self.code, self.code.name(value)
            ):
                self.lookups.collected(self.code.name(name), self.code, value, is_added=True)
        return node.named_children

    def _parameter(self, node: Node) -> list[Node]:
        """A default value, or an argument given by name."""
        name = node.child_by_field_name("name")
        self._bind(node, name, _value_of(node), is_argument=node.type == "keyword_argument")
        if name is not None:  # what is behind the name can be called there
            self.outline.use((f"={node.id}",), self.code.row_of(node))
        return [child for child in node.named_children if child != name]

    def _loop(self, node: Node) -> list[Node]:
        left, right = (node.child_by_field_name(name) for name in ("left", "right"))
        self._bind(node, left, right, is_each=True)
        if right is not None:
            self.lookups.gone_through(self.code, right)
        return node.named_children

    def _comparison(self, node: Node) -> list[Node]:
        for operand in node.named_children:
            self._how[operand.id] = Use.ASKED  # comparing gives it to nobody
        return node.named_children

    def _statement(self, node: Node) -> list[Node]:
        only = node.named_children
        if len(only) == 1:
            self._how[only[0].id] = Use.BOUND  # nor does a line of its own
            if self.code.row is not None and only[0].type in ("identifier", "attribute"):
                # But "eval" gives back what its text names.
                self.outline.use(self._chain_in(self.code, only[0]), self.code.row_of(node))
            if only[0].type == "string":
                return self._string(only[0], is_read=self.reads_documentation)
        return only

    def _definition(self, node: Node) -> list[Node]:
        name = node.child_by_field_name("name")
        self._leave_open(name)
        if name is not None:
            self.outline.defined.add(self.code.name(name))
            if node.type == "class_definition":
                given = node.child_by_field_name("superclasses")
                bases = given.named_children if given is not None else ()
                names = [self._chain_in(self.code, base)[-1] for base in bases]
                self.decoded.enter_class(node, self.code.name(name), names)
                body = node.child_by_field_name("body")
                for part in body.named_children if body is not None else ():
                    method = part.child_by_field_name("name")
                    if method is not None and self.code.name(method) == "__init__":
                        self.lookups.defined(self.code.name(name), self.code, part)
            else:
                is_static = node.id in self._static
                parameters = positions(self.code, node)
                self.decoded.enter(node, self.code.name(name), parameters, is_static)
                self.lookups.defined(self.code.name(name), self.code, node)
            if self.code.row is None:
                self._outline_definition(node, self.code.name(name))
        return [child for child in node.named_children if child != name]

    def _lambda(self, node: Node) -> list[Node]:
        self.decoded.enter_lambda(self.code, node, positions(self.code, node))
        return node.named_children

    def _outline_definition(self, node: Node, name: str) -> None:
        if node.type == "class_definition":
            bases = []
            given = node.child_by_field_name("superclasses")
            for base in given.named_children if given is not None else ():
                if base.type == "subscript":  # Cache[K, V]
                    base = base.child_by_field_name("value")
                if base.type in ("identifier", "attribute"):
                    self._not_run.add(base.id)
                    self._declares.add(base.id)
                    bases.append(self._chain_in(self.code, base))
                    self.names.make_class(name, bases[-1])
            self.outline.class_(name, node.start_point[0], node.end_point[0], bases)
            return
        self._functions.append((node.end_byte, name))
        if rows := _rows_below(node, node.child_by_field_name("body")):
            self.outline.function(name, *rows, self._parameter_names(node))

    def _parameter_names(self, function: Node) -> Iterator[str]:
        parameters = function.child_by_field_name("parameters")
        pending = parameters.named_children if parameters is not None else []
        while pending:
            node = pending.pop()
            if node.type == "identifier":
                yield self.code.name(node)
            elif node.type in ("default_parameter", "typed_default_parameter"):
                pending.append(node.child_by_field_name("name"))
            elif node.type != "type":
                pending += node.named_children

    def _give(self, name: str, value: Chain, node: Node) -> None:
        self.names.bind(name, value)
        self.outline.bind(name, value, self.code.row_of(node))

    def _decorated(self, node: Node) -> list[Node]:
        definition = node.child_by_field_name("definition")
        name = definition and definition.child_by_field_name("name")
        if name is not None:
            decorators = []
            for child in node.named_children:
                if child.type == "decorator" and child.named_children:
                    decorator = child.named_children[0]
                    if decorator.type == "call":
                        decorator = decorator.child_by_field_name("function")
                    is_named = decorator.type in ("identifier", "attribute")
                    chain = self._chain_in(self.code, decorator) if is_named else ("",)
                    decorators.append(chain[-1])
            if "staticmethod" in decorators:
                self._static.add(definition.id)
            row = self.code.row_of(definition)
            rows = None
            if definition.type == "function_definition" and self.code.row is None:
                rows = _rows_below(definition, definition.child_by_field_name("body"))
            if decorators:  # what comes out can be an object of a class
                self.outline.bind(self._name(name), (decorators[0], CALLED), row)
            self.outline.decorated.append(
                Decorated(self._name(name), tuple(decorators), row, rows and rows[0])
            )
        return node.named_children

    def _if(self, node: Node) -> list[Node]:
        condition = node.child_by_field_name("condition")
        written = re.sub(r"[\s()]", "", self.code.text(condition)[:_MAX_CONDITION_CHARS])
        if (
            self._can_be_main
            and self.code.row is None
            and _IS_MAIN_RE.fullmatch(written)
            and (rows := _rows_below(node, node.child_by_field_name("consequence")))
        ):
            self.outline.main(*rows)
        return node.named_children

    def _with(self, node: Node) -> list[Node]:
        clause = next((c for c in node.named_children if c.type == "with_clause"), None)
        for item in clause.named_children if clause is not None else ():
            value = item.child_by_field_name("value")
            if value is None or value.type != "as_pattern" or value.named_child_count != 2:
                continue
            opened, target = value.named_children
            if target.named_child_count == 1 and target.named_children[0].type == "identifier":
                self._opened.add(target.id)
                name = self.code.name(target.named_children[0])
                self.lookups.paths.opened(self.code, name, opened, node)
                self.decoded.bind(name, self.code, opened)
                self.lookups.made_from(name, self.code, opened)
        return node.named_children

    def _set_outside(self, node: Node) -> list[Node]:
        names = [self._name(name) for name in node.named_children]
        self.outline.set_outside.update(names)
        self.decoded.share(names)
        return []

    def _parameters(self, node: Node) -> list[Node]:
        for child in node.named_children:
            self._leave_open(child)
        return [child for child in node.named_children if child.type != "identifier"]

    def _open_target(self, node: Node) -> list[Node]:
        """Where a name is given something that is not in the code: "with", "except", "case"."""
        self._leave_open(node, is_opened=node.id in self._opened)
        return node.named_children

    def _augmented(self, node: Node) -> list[Node]:
        left = node.child_by_field_name("left")
        self._leave_open(left)
        self.lookups.updated(self.code, left)
        name = left and (left.child_by_field_name("attribute") or left)
        if name is not None and name.type == "identifier":
            value = node.child_by_field_name("right")
            self.lookups.made_from(self.code.name(name), self.code, value)
            if value is not None and node.child_by_field_name("operator").type == "|=":
                self.lookups.collected(self.code.name(name), self.code, value, is_added=True)
        self._bind_values([left], [node])
        return node.named_children

    def _return(self, node: Node) -> list[Node]:
        while self._functions and self._functions[-1][0] <= node.start_byte:
            self._functions.pop()
        if node.named_children:
            self.decoded.give_back(self.code, node.named_children[0])
        if self._functions and node.named_children:
            self.lookups.made_from(self._functions[-1][1], self.code, node.named_children[0])
            self.lookups.gives_back(self._functions[-1][1], self.code, node.named_children[0])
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
        written = node_text(self.code.source, node)
        name = written if written.isascii() else plain_name(written)
        is_disguised = name is not written and name.isascii()
        if is_disguised or (written[:1] in ("_", "O", "o", "I", "l") and _is_mangled(written)):
            row = self.code.row_of(node)
            self._report(KIND_PY_HIDDEN_NAME, row, name[:40], Capability.MANGLED_NAMES)
        return name

    def _use(self, chain: Chain, node: Node) -> None:
        row, how = self.code.row_of(node), self._how.pop(node.id, Use.NAMED)
        if how in (Use.BOUND, Use.ASKED):
            self.outline.read(chain[1:], row)
        elif node.id not in self._not_run:
            self.outline.use(chain, row)
        elif node.id in self._declares:
            how = Use.DECLARED
        self.names.use(chain, row, how)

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
                self._give(name, (self.code.name(node),), node)
                self._how.setdefault(node.id, Use.BOUND)
            elif kind == "attribute":
                parts = []
                while node.type == "attribute":
                    self._how.setdefault(node.id, Use.BOUND)
                    parts.append(self.code.name(node.child_by_field_name("attribute")))
                    node = node.child_by_field_name("object")
                if node.type == "identifier":
                    self._give(name, (self.code.name(node), *reversed(parts)), node)
                    continue
                inner = name_of(node)
                self._give(name, (inner, *reversed(parts)), node)
                if inner not in self._named and node.type not in _RESULTS:
                    self._named.add(inner)
                    pending.append((inner, node))
            elif kind in _RESULTS:
                self._how.setdefault(node.id, Use.BOUND)
                self._give(name, (name_of(node),), node)
            elif kind in _ASSIGNMENTS:
                # Its own visit gives this name to the value.
                self._give(name, (f"={node.id}",), node)
            elif kind in _COMPREHENSIONS:
                pending.append((name, node.child_by_field_name("body")))
            elif kind in _TRANSPARENT:
                pending += [(name, child) for child in node.named_children]

    def _bind(
        self,
        node: Node,
        target: Node | None,
        value: Node | None,
        is_each: bool = False,
        is_argument: bool = False,
    ) -> None:
        """Let each name in ``target`` stand for whatever ``value`` can give."""
        if target is None or value is None:
            return
        given = f"={node.id}"
        self._flow(given, value)
        self._bind_strings(target, value, is_each)
        if not is_argument:
            targets, values = _pairs(target, value, is_each)
            if len(targets) != len(values):
                values = [value] * len(targets)
            self._bind_values(targets, values, is_each)
        pending = [target]
        while pending:
            part = pending.pop()
            if part.type in ("identifier", "attribute"):
                name = self.code.name(part.child_by_field_name("attribute") or part)
                self._give(name, (given,), node)
                if part.type == "attribute":
                    self.outline.set_attributes.add(name)
                    if self.code.text(part.child_by_field_name("object")) not in ("self", "cls"):
                        # Whoever has the object can call it, as with "sys.excepthook".
                        self.outline.use((given,), self.code.row_of(part))
                elif node.type in ("assignment", "for_statement"):
                    self.outline.assign(name, self.code.row_of(part))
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
        targets, values = _pairs(target, value, is_each)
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

    def _bind_values(self, targets: list[Node], values: list[Node], is_each: bool = False) -> None:
        """The same to follow back what is run."""
        pending = list(zip(targets, values, strict=False))
        while pending:
            target, value = pending.pop()
            if target.type == "identifier":
                self.decoded.bind(self.code.name(target), self.code, value, is_each)
            elif target.type == "attribute":
                name = self.code.name(target.child_by_field_name("attribute"))
                self.decoded.bind(f".{name}", self.code, value, is_each)
            elif target.type == "subscript":
                self.decoded.add(self.code, target, value)
            else:
                pending += [(part, value) for part in operands_of(target)]

    def _leave_open(self, target: Node | None, is_opened: bool = False) -> None:
        """The names in ``target`` can be given any string."""
        pending = [target]
        while pending:
            part = pending.pop()
            if part is None:
                continue
            if part.type == "identifier":
                name = self.code.name(part)
                self.strings.leave_open(name)
                self.outline.bind(name, None, self.code.row_of(part))
                if not is_opened:
                    self.lookups.paths.leave_open(name)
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
        result, row = name_of(node), self.code.row_of(node)
        self.decoded.call(self.code, node)
        if chain[-1] in _ADDING_METHODS and function.type == "attribute":
            for argument in given:
                holder = function.child_by_field_name("object")
                self.decoded.add(self.code, holder, argument, chain[-1])
        self._give(result, (*chain, CALLED_EMPTY if empty else CALLED), node)
        self._outline_call(node, chain, given)
        if how not in (Use.BOUND, Use.ASKED):
            self.outline.use((result,), row)
        if function.type not in ("identifier", "attribute"):  # (a or b)()
            self.outline.use(chain, row)
        self.lookups.call(self.code, node, chain, how)
        if how in _GOES_ON:
            self.names.use((result,), row, how)
        name = chain[-1]
        if name in JOINING:
            self.lookups.paths.joined(self.code, node)
        if name in _STRING_METHODS or "decode" in name or "hex" in name:
            self.lookups.built(self.code, node)
        is_new_class = name == "type" and len(given) > 1
        if function.type == "identifier" and name in _ASKING and not is_new_class:
            pending = list(given)
            while pending:
                argument = pending.pop()
                self._how[argument.id] = Use.ASKED
                if argument.type == "tuple":
                    pending += argument.named_children
        return node.named_children

    def _outline_call(self, node: Node, chain: Chain, given: list[Node]) -> None:
        row = self.code.row_of(node)
        last = row if self.code.row is not None else node.end_point[0]
        self.outline.call(chain, row, last, is_idle=chain[-1] in _MAKES_CLIENT)
        if chain[-1] in _CALLS_WHAT_IT_IS_GIVEN or chain in _AT_EXIT:
            for argument in given:
                if argument.type == "keyword_argument":
                    argument = argument.child_by_field_name("value")
                if argument is not None and argument.type in ("identifier", "attribute"):
                    self.outline.call(self._chain_in(self.code, argument), row, last)

    def _subscript(self, node: Node) -> list[Node]:
        how = self._how.pop(node.id, Use.NAMED)
        base = node.child_by_field_name("value")
        keys = node.children_by_field_name("subscript")
        self._words.update(key.id for key in keys)
        if base is None:
            return node.named_children
        self._how.setdefault(base.id, Use.BOUND)
        self._only_names(keys)  # also of types, as in Callable[[Path], str]
        chain = self._chain_in(self.code, base)
        self._give(name_of(node), (*chain, ITEM), node)
        self.outline.read(chain, self.code.row_of(node))
        if how in _GOES_ON:
            self.outline.use((name_of(node),), self.code.row_of(node))
            self.names.use((name_of(node),), self.code.row_of(node), how)
        if len(keys) == 1:
            if keys[0].type == "slice":
                self.lookups.built(self.code, node)
            elif keys[0].type != "integer":
                self.lookups.key(self.code, node, how)
        return node.named_children

    def _operation(self, node: Node) -> list[Node]:
        symbol = self.code.text(node.child_by_field_name("operator"))
        if symbol == "/":
            self.lookups.paths.joined(self.code, node)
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
            self.decoded.imported(
                alias or module[0], module[-1], self._has_module(".".join(module))
            )
            self.lookups.paths.imported(alias or module[0], module)
        return []

    def _import_from(self, node: Node) -> list[Node]:
        source = node.child_by_field_name("module_name")
        module: Chain = self._dotted(source)
        level = 0
        if source is not None and source.type == "relative_import":
            folder = next((c for c in source.named_children if c.type == "dotted_name"), None)
            module = (RELATIVE, *self._dotted(folder))
            level = self.code.text(source.named_children[0]).count(".")
        if not module:
            return []
        is_own = level > 0 or self._has_module(".".join(module))
        for child in node.children_by_field_name("name"):
            name, alias = self._imported(child)
            if name:
                self.decoded.imported(alias or name[-1], name[-1], is_own)
                given = alias or name[-1]
                self.names.imports((*module, *name), self.code.row_of(child), given, level)
                self.strings.leave_open(given, is_import=True)
                self.lookups.paths.imported(given, module)
        if any(c.type == "wildcard_import" for c in node.named_children):
            self.names.imports_all(module, self.code.row_of(node), level)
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
                        # Python 2 runs what is in backticks.
                        self._has_backticks = True
                        self.result.had_errors |= self.code.row is None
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
            self.lookups.paths.text(value)
            _check_text(self.result, value, row, self.excerpts, node.id in self._words)
            if known := _DOTTED_NAMES.get(value):
                self.names.report(known, row)
            if _IMPORT_CALL_RE.search(value) or (self.sets_annotations and "(" in value):
                self.lookups.text(value, row, is_code=False)
        found = encoded_payload(value)
        if not found and (has_escapes or "\n" in value):
            found = self.lookups.literal(value.encode("latin-1", "replace"), row)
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
        pending = [(child, False, True) for child in node.named_children]
        while pending:
            child, in_operation, is_type = pending.pop()
            is_type &= child.type in _PARTS_OF_TYPES
            row = self.code.row_of(child)
            is_operation = child.type == "binary_operator"
            # The first part of a long sum is a sum again, and so on.
            is_whole = is_operation and not in_operation
            if is_whole or child.type in ("string", "concatenated_string"):
                constant = self.strings.fold(self.code, child).only
                if constant and "(" in constant.text:
                    self.lookups.text(constant.text, row)
            if child.type == "generic_type":  # runs "__class_getitem__"
                self.outline.read((self.code.name(child.named_children[0]),), row)
            if child.type not in ("type", "call"):  # those have a visit of their own
                if is_type:
                    self._not_run.add(child.id)
                    if not self._uses_types:
                        self._declares.add(child.id)
                pending += [(part, is_operation, is_type) for part in child.named_children]
        return node.named_children

    def _only_names(self, nodes: Iterable[Node]) -> None:
        pending = list(nodes)
        while pending:
            node = pending.pop()
            self._not_run.add(node.id)
            if node.type in ("list", "tuple"):
                pending += node.named_children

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

    def _pair(self, node: Node) -> list[Node]:
        self._words.update(child.id for child in node.named_children)
        return node.named_children

    def _sequence(self, node: Node) -> list[Node]:
        items = [child for child in node.named_children if child.type != "comment"]
        # The rest of a command may be added to a list that only has its first word.
        if len(items) > 1 and all(
            item.type == "string" and _WORD_RE.fullmatch(self.code.text(item)) for item in items
        ):
            self._words.update(item.id for item in items)
        texts = [self.strings.fold(self.code, item).only for item in items[:_MAX_WORDS]]
        if len(texts) > 1 and all(texts):
            for separator in ("/", " "):  # the parts of a path, or the words of a command
                joined = separator.join(text.text for text in texts if text)
                for kind, what, capability in places_in_text(joined):
                    self._report(kind, self.code.row_of(node), what, capability)
        return node.named_children if node.type == "set" else self._character_codes(node)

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
    **dict.fromkeys(("return_statement", "yield"), _Walk._return),
    "binary_operator": _Walk._operation,
    "comparison_operator": _Walk._comparison,
    "expression_statement": _Walk._statement,
    "if_statement": _Walk._if,
    "with_statement": _Walk._with,
    "decorated_definition": _Walk._decorated,
    **dict.fromkeys(("list", "tuple", "set"), _Walk._sequence),
    "pair": _Walk._pair,
    **dict.fromkeys(("function_definition", "class_definition"), _Walk._definition),
    "lambda": _Walk._lambda,
    **dict.fromkeys(("parameters", "lambda_parameters"), _Walk._parameters),
    **dict.fromkeys(("as_pattern_target", "case_pattern"), _Walk._open_target),
    "keyword_pattern": _Walk._keyword_pattern,
    "type": _Walk._annotation,
    "import_statement": _Walk._import,
    "import_from_statement": _Walk._import_from,
    "exec_statement": _Walk._exec,
    "comment": _Walk._comment,
    **dict.fromkeys(("global_statement", "nonlocal_statement"), _Walk._set_outside),
    "future_import_statement": _Walk._nothing,
}


def _rows_below(statement: Node, body: Node | None) -> tuple[int, int] | None:
    """The rows of a body, if it does not start on the row where the line above it ends."""
    colon = next((child for child in statement.children if child.type == ":"), None)
    if body is None or colon is None or body.start_point[0] <= colon.start_point[0]:
        return None
    return body.start_point[0], body.end_point[0]


def _pairs(target: Node, value: Node, is_each: bool) -> tuple[list[Node], list[Node]]:
    """Which part of a target is given which expression. The numbers differ if nobody knows."""
    if target.type not in ("pattern_list", "tuple_pattern"):
        return [target], [value]
    is_listed = value.type in ("expression_list", "tuple") and not is_each
    return operands_of(target), operands_of(value) if is_listed else []


def _is_constant(node: Node | None) -> bool:
    if node is None:
        return False
    if node.type == "string":
        return all(child.type != "interpolation" for child in node.named_children)
    return node.type in _CONSTANTS


def _read_top(outline: Outline, code: PythonCode) -> None:
    """Which names at the top level build tools can read without loading the file."""
    constants: set[str] = set()
    others: set[str] = set()
    is_first = True
    for statement in code.tree.root_node.named_children:
        if statement.type == "comment":
            continue
        only = statement.named_children[0] if statement.named_child_count == 1 else None
        if statement.type == "expression_statement" and only is not None:
            if is_first:
                outline.has_documentation = only.type in ("string", "concatenated_string")
            if only.type == "assignment":
                target = only.child_by_field_name("left")
                if target is not None and target.type == "identifier":
                    is_constant = _is_constant(only.child_by_field_name("right"))
                    (constants if is_constant else others).add(code.name(target))
        is_first = False
    outline.constants = frozenset(constants - others)


def _value_of(node: Node) -> Node | None:
    return node.child_by_field_name("right") or node.child_by_field_name("value")


def _is_mangled(name: str) -> bool:
    return _MANGLED_RE.fullmatch(name[:_MAX_ESCAPED_NAME_CHARS]) is not None
