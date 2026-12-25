"""Resolve what a Python file reaches through strings.

``getattr(os, name)``, ``__import__(name)`` and ``exec(text)`` do whatever the string says. Where
it can be worked out (``py_strings``), the call is treated like the plain code that would do the
same: the module is loaded, the attribute is used, the text is read as part of the file. Where it
cannot, the call itself is reported, because then nobody can tell what it does.

One string can lead to the function that reads the next one, as in
``getattr(__import__("builtins"), "ex" + "ec")("...")``, so this goes in rounds until nothing new
turns up. Ordinary code needs two or three. Code that is not done after ``_MAX_ROUNDS`` is nested
only to be hard to follow, and is reported for that.
"""

from __future__ import annotations

from bisect import bisect_left
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from tree_sitter import Node

from ..deadline import Deadline
from .encoded import binary_payload, encoded_payload
from .patterns import (
    download_commands,
    has_fetch_command,
    public_ipv4_literals,
    sensitive_paths,
)
from .pickles import HasModule, read_pickle
from .py_flow import ANY_MODULE, JUDGED_BY_CALL, RELATIVE, TELLING_PARTS, Chain, NameFlow, Use
from .py_names import (
    ATTRIBUTE_METHODS,
    CODE_RUNNERS,
    GETTERS,
    IMPORTERS,
    KEY_GETTERS,
    KEY_METHODS,
    KNOWN,
    SETTER_METHODS,
    SETTERS,
    TELLING_WORDS,
    UNREPORTED_MODULES,
    UPDATE_METHODS,
    VIEWS,
    plain_name,
)
from .py_paths import FilePaths
from .py_source import as_python_reads, read_source
from .py_strings import (
    Constant,
    PythonCode,
    StringFolder,
    is_sum,
    operands_of,
    telling_words,
)
from .schema import (
    KIND_PY_FETCH_COMMAND,
    KIND_PY_HIDDEN_NAME,
    KIND_PY_IP,
    KIND_PY_PAYLOAD,
    KIND_PY_REMOTE_COMMAND,
    KIND_PY_SENSITIVE_PATH,
    Capability,
)
from .syntax_tree import in_time

_MAX_ROUNDS = 10
_DETAIL_CHARS = 40
# A string can be read at any number of places, so what is done with each of them must not depend
# on its length. No name that is looked for comes near this.
_MAX_NAME_CHARS = 200
_SORTED_PARTS = sorted(TELLING_PARTS)
_JUDGED = JUDGED_BY_CALL | KEY_GETTERS.keys() | VIEWS | SETTERS
# Code runners that can be given the variables of the code.
_TAKE_NAMESPACE = CODE_RUNNERS.keys() - {"builtins.compile", "typing.ForwardRef"}
_RUN_A_FILE = frozenset({"builtins.exec", "builtins.eval", "builtins.compile"})
_LOOKUP_METHODS = KEY_METHODS | ATTRIBUTE_METHODS | SETTER_METHODS | UPDATE_METHODS
_GIVES_DICTIONARY = frozenset({"builtins.vars", "inspect.getmembers"})
# Modules that some unknown function may load, if it is given their name.
_LOADABLE = UNREPORTED_MODULES | {"subprocess", "_posixsubprocess", "ctypes"}

Report = Callable[[str, int, str, Capability], None]
UseName = Callable[[Chain, int], None]
Sign = tuple[str, str, Capability]  # kind, detail and what it says about the code


@dataclass(slots=True)
class _Site:
    """A call, or a string in brackets."""

    code: PythonCode
    node: Node
    how: Use  # what the code does with the result

    @property
    def row(self) -> int:
        return self.code.row_of(self.node)

    @property
    def result(self) -> str:
        return name_of(self.node)


@dataclass(frozen=True, slots=True)
class _InnerCode:
    """A constant that is run as code."""

    text: str
    is_read: bool  # in the encoding it names
    hidden: str = ""  # the words that putting it together keeps from a reader


@dataclass(slots=True)
class _Arguments:
    positional: list[Node] = field(default_factory=list)
    named: dict[str, Node] = field(default_factory=dict)
    has_more: bool = False  # ``*rest`` or ``**rest``: any argument can be in there

    @classmethod
    def of(cls, site: _Site) -> _Arguments:
        found = cls()
        arguments = site.node.child_by_field_name("arguments")
        if arguments is None or arguments.type != "argument_list":
            return found
        for node in operands_of(arguments):
            if node.type in ("list_splat", "dictionary_splat"):
                found.has_more = True
            elif node.type == "keyword_argument":
                name = site.code.name(node.child_by_field_name("name"))
                found.named[name] = node.child_by_field_name("value")
            elif not found.has_more:
                found.positional.append(node)
        return found

    def get(self, parameter: int | str) -> Node | None:
        if isinstance(parameter, str):
            return self.named.get(parameter)
        return self.positional[parameter] if parameter < len(self.positional) else None


def name_of(node: Node) -> str:
    """A name for an expression that has none in the code."""
    return f"#{node.id}"


class Lookups:
    """The calls and keys of one file, collected while its tree is walked."""

    def __init__(
        self,
        names: NameFlow,
        report: Report,
        chain_of: Callable[[PythonCode, Node], Chain],
        read_inner: Callable[[str, int], bool | None],
        use_name: UseName,
        repeat: Callable[[int, int], None],
        has_module: HasModule,
        deadline: Deadline,
    ) -> None:
        self.names = names
        self.strings = StringFolder(self._functions, deadline)
        self.paths = FilePaths(self.strings, self._functions)
        self.file_runs: dict[tuple[int, str], tuple[str, str, int]] = {}
        self._use_name = use_name
        self._repeat = repeat  # told the first row that runs a text, and any other one that does
        self._report = report
        self._chain_of = chain_of
        # Walks a text as part of the file. False if it has errors, None if it is not read.
        self._read_inner = read_inner
        self._has_module = has_module
        self._pickles: dict[bytes, str] = {}  # those that are one string in the source
        self._deadline = deadline
        self._calls: dict[Chain, list[_Site]] = {}
        self._plain_calls: dict[Chain, int] = {}  # how many of them are done with
        self._keys: list[_Site] = []
        self._built: list[tuple[PythonCode, Node]] = []
        self._checked: dict[Constant, list[Sign]] = {}  # what each shows, one sign of a kind
        self._handled: set[tuple[int, str, object]] = set()
        self._last_row = 0  # of what was handled
        self._dictionaries = {"__dict__"}  # what stands for the attributes of an object
        self.uses_own_module = False  # whose attributes are the variables of the file
        # What was looked up by a string that is not, or not only, one of the constants found.
        self._open: dict[tuple[int, str], Callable[[], None]] = {}
        self._inner_code: dict[Constant, _InnerCode] = {}
        self._inner_texts: dict[str, bool | None] = {}  # and how reading them went
        self._first_rows: dict[str, int] = {}
        self._texts: list[tuple[str, int, bool]] = []
        self._stores: list[tuple[_Site, Node, bool]] = []
        self._updates: list[tuple[PythonCode, Node]] = []
        # Calls that give back what they are given, or its dictionary, with the row.
        self.passed_on: list[tuple[str, Chain, int]] = []

    # What the walk tells

    def call(self, code: PythonCode, node: Node, function: Chain, how: Use) -> None:
        self._calls.setdefault(function, []).append(_Site(code, node, how))

    def key(self, code: PythonCode, node: Node, how: Use) -> None:
        self._keys.append(_Site(code, node, how))

    def stored(self, code: PythonCode, target: Node, value: Node, is_each: bool) -> None:
        """``target`` is a string in brackets, to which something is assigned."""
        self._stores.append((_Site(code, target, Use.BOUND), value, is_each))

    def updated(self, code: PythonCode, target: Node) -> None:
        """``target |= ...``"""
        self._updates.append((code, target))

    def built(self, code: PythonCode, node: Node) -> None:
        """An expression that can put a string together."""
        self._built.append((code, node))

    def text(self, text: str, row: int, is_code: bool = True) -> None:
        """Text in the file that something may run as code."""
        self._texts.append((text, row, is_code))

    def literal(self, data: bytes, row: int) -> str:
        """What packed or compiled content a string in the source is, or ""."""
        pickle = read_pickle(data, self._has_module)
        if pickle.code:
            self.text(pickle.code, row)
            self._pickles[data] = pickle.kind
        return pickle.kind or binary_payload(data)

    # Rounds

    def resolve(self) -> None:
        try:
            for _ in range(_MAX_ROUNDS):
                self.names.spread(self._deadline)
                self.strings.start_round()
                before = len(self._handled), self.strings.is_all_open
                self._round(self._deadline)
                if before == (len(self._handled), self.strings.is_all_open):
                    break
            else:
                self._hidden(self._last_row, "nested lookups")
            self._check_built(self._deadline)
            self.paths.close()
        finally:
            for report in self._open.values():
                report()

    def _round(self, deadline: Deadline) -> None:
        """Handle every call and key again."""
        # Only now, as the walk over the file cannot be left for another text half way.
        texts, self._texts = self._texts, []
        for text, row, is_code in in_time(texts, deadline):
            self._handled.add((0, "text", text))
            self._last_row = row
            has_no_errors = self._read(text, row)
            # Prose has errors, too, but does not name what the analysis looks for.
            is_unclear = is_code and not has_no_errors and telling_words(text)
            if has_no_errors is None or is_unclear:
                self.names.report("builtins.eval", row)
        for site, value, is_each in in_time(list(self._stores), deadline):
            base = self._chain_of(site.code, site.node.child_by_field_name("value"))
            key = site.node.child_by_field_name("subscript")
            self._store(site, base, key, value, is_each)
        for code, target in in_time(list(self._updates), deadline):
            if self.names.is_namespace(self._chain_of(code, target)):
                self.strings.leave_all_open()
        for chain, sites in in_time(list(self._calls.items()), deadline):
            functions = self.names.stands_for(chain) & _JUDGED
            if not functions and chain[-1] not in _LOOKUP_METHODS:
                # The rest is nothing that a later round can say more about.
                for site in in_time(sites[self._plain_calls.get(chain, 0) :], deadline):
                    self._unknown_call(site)
                self._plain_calls[chain] = len(sites)
                continue
            for site in in_time(list(sites), deadline):
                self._call(site, chain, functions)
        for site in in_time(list(self._keys), deadline):
            base = site.node.child_by_field_name("value")
            key = site.node.child_by_field_name("subscript")
            self._look_up_key(site, self._chain_of(site.code, base), key)

    def _is_new(self, site: _Site, function: str, value: object = "") -> bool:
        key = (site.node.id, function, value)
        if key in self._handled:
            return False
        self._handled.add(key)
        self._last_row = site.row
        return True

    def _functions(self, code: PythonCode, node: Node) -> tuple[set[str], bool]:
        chain = self._chain_of(code, node)
        return self.names.stands_for(chain), self.names.is_certain(chain)

    def _names_in(self, site: _Site, node: Node | None) -> tuple[list[Constant], bool]:
        """The names that the expression can give, and whether it can give any others."""
        folded = self.strings.fold(site.code, node)
        texts = [c for c in folded.values if isinstance(c.value, str | bytes)]
        names = [c for c in texts if len(c.value) <= _MAX_NAME_CHARS]
        return names, not folded.is_complete or len(names) < len(texts)

    def _leave(self, site: _Site, function: str, is_open: bool, report: Callable) -> None:
        """Remember whether the string is still unknown. The last round decides."""
        if is_open:
            self._open[site.node.id, function] = report
        else:
            self._open.pop((site.node.id, function), None)

    # Calls

    def _call(self, site: _Site, chain: Chain, functions: set[str]) -> None:
        arguments = _Arguments.of(site)
        for function in sorted(functions):
            if function in CODE_RUNNERS:
                self._run(site, function, arguments)
            elif function in IMPORTERS:
                self._import(site, function, arguments)
            elif function in GETTERS:
                self._get(site, function, arguments)
            elif function in KEY_GETTERS:
                position, key = KEY_GETTERS[function]
                base = None if position is None else arguments.get(position)
                looked_in = ("",) if base is None else self._chain_of(site.code, base)
                self._look_up_key(site, looked_in, arguments.get(key))
            elif function in SETTERS:
                self._set(site, self._first(site, arguments), arguments)
            elif self._is_new(site, function):
                for argument in arguments.positional:
                    given = self._chain_of(site.code, argument)
                    self.names.bind(site.result, given)
                    if function in _GIVES_DICTIONARY:
                        self._dictionaries.add(site.result)
                        given = (*given, "__dict__")
                        self.names.bind(site.result, given)
                    self.passed_on.append((site.result, given, site.row))
        if len(chain) > 1 and (arguments.positional or chain[-1] in UPDATE_METHODS):
            method = chain[-1]
            if method in KEY_METHODS:
                self._look_up_key(site, chain[:-1], arguments.positional[0])
            if method in SETTER_METHODS:
                self._set(site, chain[:-1], arguments)
            elif method in UPDATE_METHODS:
                # Also dict.update(globals(), ...)
                if self.names.can_hold_names(chain[:-1]) or (
                    self.names.is_namespace(self._first(site, arguments))
                ):
                    self.strings.leave_all_open()
            elif method in ATTRIBUTE_METHODS:
                given = arguments.positional
                looked_in = self._chain_of(site.code, given[0]) if given[1:] else chain[:-1]
                self._look_up(site, looked_in, given[min(1, len(given) - 1)], "builtins.getattr")
        if not functions:
            self._unknown_call(site)

    def _first(self, site: _Site, arguments: _Arguments) -> Chain:
        first = arguments.get(0)
        return ("",) if first is None else self._chain_of(site.code, first)

    def _set(self, site: _Site, base: Chain, arguments: _Arguments) -> None:
        """``setattr(object, name, value)`` and the methods that do the same."""
        if len(arguments.positional) > 1:
            key, value = arguments.positional[-2:]
            self._store(site, base, key, value)

    def _store(
        self, site: _Site, base: Chain, key: Node | None, value: Node, is_each: bool = False
    ) -> None:
        """A variable or an attribute, whose name is a string, is given a value."""
        names, is_open = self._names_in(site, key)
        for constant in names:
            name = plain_name(constant.text)
            if name and self._is_new(site, "=", constant):
                self.strings.bind(name, site.code, value, is_each)
                self.names.bind(name, self._chain_of(site.code, value))
        if is_open and (self.names.is_namespace(base) or self.uses_own_module):
            self.strings.leave_all_open()

    def _unknown_call(self, site: _Site) -> None:
        """A function from another file can be one that loads or looks up what it is told."""
        given = _Arguments.of(site).positional
        strings = [
            node
            for node in (*given[:1], *given[1:][-1:])
            if node.type == "string" and node.end_byte - node.start_byte <= _DETAIL_CHARS
        ]
        if not strings or not self._is_new(site, ""):
            return
        for node in strings:
            constant = self.strings.fold(site.code, node).only
            if constant is None:
                continue
            if constant.text in _LOADABLE:
                self.names.bind(site.result, (ANY_MODULE, constant.text))
            elif node is not given[0] and site.how is Use.CALLED:
                looked_in = self._chain_of(site.code, given[0])
                self.names.use((*looked_in, constant.text), site.row, site.how)

    def _run(self, site: _Site, function: str, arguments: _Arguments) -> None:
        if function in _TAKE_NAMESPACE and (arguments.positional[1:] or arguments.named):
            self.strings.leave_all_open(in_text=True)
        is_compile = function == "builtins.compile"
        if is_compile and not (len(arguments.positional) > 2 or arguments.named.keys() & {"mode"}):
            return  # re.compile, which files import under this name
        is_open = arguments.has_more
        path = None
        for parameter in CODE_RUNNERS[function]:
            node = arguments.get(parameter)
            if node is None or node.type == "lambda":  # timeit also takes a function
                continue
            folded = self.strings.fold(site.code, node)
            if not (folded.values or is_open) and function in _RUN_A_FILE:
                path = self.paths.read_by(site.code, node)
            is_open |= not folded.is_complete and path is None
            for constant in folded.values:
                if not isinstance(constant.value, str | bytes):
                    is_open = True
                elif self._is_new(site, function, constant):
                    self._run_constant(site.row, function, constant)
        if path is not None and not is_open:
            self.file_runs[site.node.id, function] = (function, path, site.row)
        else:
            self.file_runs.pop((site.node.id, function), None)
        self._leave(site, function, is_open, lambda: self.names.report(function, site.row))

    def _run_constant(self, row: int, function: str, constant: Constant) -> None:
        if constant not in self._inner_code:
            self._inner_code[constant] = _as_code(constant)
        code = self._inner_code[constant]
        if constant.was_encoded:
            self._report(KIND_PY_PAYLOAD, row, "decoded and run", Capability.ENCODED_PAYLOAD)
        if constant.was_encoded or not code.is_read:
            self.names.report(function, row)
        elif code.hidden:
            self._hidden(row, code.hidden)
        self._run_text(code.text, row, function)

    def _run_text(self, text: str, row: int, function: str) -> None:
        if not self._read(text, row):
            self.names.report(function, row)

    def _read(self, text: str, row: int) -> bool | None:
        """Read a text as part of the file, once, wherever it is used."""
        if text not in self._inner_texts:
            self._first_rows[text] = row
            self._inner_texts[text] = self._read_inner(text.lstrip(" \t"), row)
        elif row != self._first_rows[text]:
            self._repeat(self._first_rows[text], row)
        return self._inner_texts[text]

    def _import(self, site: _Site, function: str, arguments: _Arguments) -> None:
        nodes = [arguments.get(parameter) for parameter in IMPORTERS[function]]
        node = next((n for n in nodes if n is not None), None)
        names, is_open = self._names_in(site, node)
        packages, is_open_package = self._packages(site, arguments)
        for constant in names:
            is_open |= constant.text.startswith(".") and is_open_package
            for package in packages:
                if self._is_new(site, function, (constant, package)):
                    self._load(site, _absolute(constant.text, package))
        if not is_open:
            self._leave(site, function, False, None)
            return
        if self._is_new(site, function):
            self.names.chosen_at_run_time(site.result)
        # Something below a package that is named here cannot be os or subprocess.
        start = self.strings.start_of(site.code, node)
        is_harmless = "." in start and not (start.startswith(".") and is_open_package)
        for package in packages:
            is_harmless &= _absolute(start, package).partition(".")[0] not in KNOWN
        self._leave(site, function, not is_harmless, lambda: self.names.report(function, site.row))

    def _packages(self, site: _Site, arguments: _Arguments) -> tuple[list[str], bool]:
        """The packages in which a name such as ".request" can be, "" for that of the file, and
        whether it can be in any other."""
        node = arguments.get(1) or arguments.get("package")
        if node is None:
            return [""], False
        names, is_open = self._names_in(site, node)
        return [constant.text.strip(".") for constant in names] or [""], is_open

    def _load(self, site: _Site, written: str) -> None:
        # An entry point is written "name = module:function".
        written = written.rpartition("=")[2].strip()
        level = len(written) - len(written.lstrip("."))
        parts = tuple(plain_name(p) for p in written.replace(":", ".").split(".") if p)
        if level or not parts:
            level = max(level, 1)
            parts = (RELATIVE, *parts)
        for module in (parts, parts[:1]):  # __import__("a.b") gives "a"
            self.names.imports(module, site.row, site.result, level)
        self.names.use((site.result,), site.row, site.how)

    def _get(self, site: _Site, function: str, arguments: _Arguments) -> None:
        position, key = GETTERS[function]
        looked_in: Chain = ("",)
        if position is not None:
            base = arguments.get(position)
            looked_in = ("",) if base is None else self._chain_of(site.code, base)
        keys = arguments.positional[key:] if position is None else [arguments.get(key)]
        for node in keys or [None]:
            self._look_up(site, looked_in, node, function)

    def _look_up(self, site: _Site, looked_in: Chain, key: Node | None, function: str) -> None:
        """An attribute whose name is a string."""
        names, is_open = self._names_in(site, key)
        for constant in names:
            parts = tuple(plain_name(p) for p in constant.text.split("."))
            self._use_name(("", *parts), site.row)
            if self.names.can_matter(parts) and self._is_new(site, function, constant):
                self.names.bind(site.result, (*looked_in, *parts))
                self.names.use((*looked_in, *parts), site.row, site.how)
        self._leave(
            site,
            function,
            is_open and not self._is_harmless(site, key),
            lambda: self.names.unresolved(looked_in, site.row, function),
        )
        # "attrgetter" only gets the object later.
        if looked_in[0] or GETTERS.get(function, (0, 0))[0] is None:
            self._leave_to_package(site, looked_in, is_open)

    def _leave_to_package(self, site: _Site, looked_in: Chain, is_open: bool) -> None:
        self._leave(
            site, "own names", is_open, lambda: self.names.leads_anywhere(looked_in, site.row)
        )

    def _is_harmless(self, site: _Site, key: Node | None) -> bool:
        """Whether no known name starts the way this one does: ``getattr(os, "O_" + flag)``."""
        start = self.strings.start_of(site.code, key)
        if "." in start:
            return False  # "attrgetter" goes from one attribute to the next
        at = bisect_left(_SORTED_PARTS, start)
        return at == len(_SORTED_PARTS) or not _SORTED_PARTS[at].startswith(start)

    def _look_up_key(self, site: _Site, looked_in: Chain, key: Node | None) -> None:
        """A string in brackets or given to ``get``: a key of any data, unless the dictionary is
        one of names."""
        names, is_open = self._names_in(site, key)
        is_namespace = self.names.is_namespace(looked_in)
        is_known = bool(self.names.stands_for(looked_in))
        how = Use.KEY if site.how is Use.NAMED else site.how
        for constant in names:
            name = plain_name(constant.text)
            if is_namespace or looked_in[-1] in self._dictionaries:
                self._use_name((name,) if is_namespace else ("", name), site.row)
            if not is_namespace and not self.names.can_matter((name,)):
                continue
            if not self._is_new(site, "[]", (constant, is_namespace, is_known)):
                continue
            if is_namespace:
                if name == ".":
                    self.uses_own_module = True
                    continue
                self._load(site, name)
                self.names.bind(site.result, (name,))
            else:
                # "fork" can be the key of any data. Used right here, it is judged by how.
                if is_known:
                    self.names.bind(site.result, (*looked_in, name))
                self.names.use((*looked_in, name), site.row, how)
        if is_namespace and is_open and self._is_new(site, "[]"):
            self.names.chosen_at_run_time(site.result)
        self._leave(
            site,
            "[]",
            is_open,
            lambda: self.names.unresolved(looked_in, site.row, "builtins.getattr", is_key=True),
        )
        # Any other dictionary only holds data, and "sys.modules" has no functions.
        if is_namespace and looked_in[-1] != "modules":
            self._leave_to_package(site, looked_in, is_open)

    # Strings that hide something

    def _check_built(self, deadline: Deadline) -> None:
        for code, node in in_time(self._built, deadline):
            if is_sum(code, node):
                constants = self.strings.runs(code, node)
            else:
                constants = list(self.strings.fold(code, node).values)
            for constant in constants:
                if not isinstance(constant.value, str | bytes):
                    continue
                signs = self._checked.get(constant)
                if signs is None:
                    self.paths.text(constant.text)
                    signs = list(self._signs_of(constant))
                    self._checked[constant] = list({s[0]: s for s in signs}.values())
                # Wherever it is used: the first place can be a function that nobody calls.
                for kind, detail, capability in signs:
                    self._report(kind, code.row_of(node), detail, capability)

    def _signs_of(self, constant: Constant) -> Iterator[Sign]:
        yield from signs_in_text(constant.text)
        text = constant.text.strip()
        if len(text) <= _MAX_NAME_CHARS:
            words = text.lower().replace(":", ".").split(".")
            if TELLING_WORDS.issuperset(words) and constant.hidden_words():
                yield KIND_PY_HIDDEN_NAME, text[:_DETAIL_CHARS], Capability.MANGLED_NAMES
        if (
            isinstance(constant.value, bytes)
            and (found := self._packed(constant.value))
            or (found := encoded_payload(constant.text))
        ):
            yield KIND_PY_PAYLOAD, found, Capability.ENCODED_PAYLOAD

    def _packed(self, data: bytes) -> str:
        if data in self._pickles:
            return self._pickles[data]
        # Nobody puts a harmless pickle together from parts.
        return read_pickle(data, lambda name: False).kind or binary_payload(data)

    def _hidden(self, row: int, name: str) -> None:
        self._report(KIND_PY_HIDDEN_NAME, row, name[:_DETAIL_CHARS], Capability.MANGLED_NAMES)


def signs_in_text(text: str) -> Iterator[Sign]:
    """What a text shows whatever it is used for."""
    for address in public_ipv4_literals(text):
        yield KIND_PY_IP, address, Capability.IP_LITERAL
    for path in sensitive_paths(text):
        yield KIND_PY_SENSITIVE_PATH, path, Capability.SENSITIVE_PATH
    if download_commands(text):
        yield KIND_PY_REMOTE_COMMAND, "", Capability.REMOTE_COMMAND
    if has_fetch_command(text):
        yield KIND_PY_FETCH_COMMAND, "", Capability.NETWORK


def _absolute(name: str, package: str) -> str:
    """``.a`` in the package ``b.c`` is ``b.c.a``, and ``..a`` is ``b.a``."""
    if not package or not name.startswith("."):
        return name
    plain = name.lstrip(".")
    parts = package.split(".")
    return ".".join([*parts[: len(parts) - (len(name) - len(plain) - 1)], plain])


def _as_code(constant: Constant) -> _InnerCode:
    hidden = ", ".join(constant.hidden_words())
    if isinstance(constant.value, bytes):
        source = read_source(constant.value)
        return _InnerCode(source.text, not source.unread_encoding, hidden)
    return _InnerCode(as_python_reads(constant.text), True, hidden)
