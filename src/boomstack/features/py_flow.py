"""What the names in one Python file stand for.

``import os as o``, ``run = o.system`` and ``self.o = os`` give a module or function another name,
and code that hides does little else. The analysers hand over every binding and every use they find;
once the whole file is read, ``sightings`` says which known names (``py_names``) the uses lead to.

The answer leans to one side: a name counts as everything it is bound to anywhere in the file,
whatever the order, the function or the branch, and attributes count by name whatever the object.
Not followed are values that pass through functions, except the environment variables. If ``os`` is
given to one, every ``x.system`` in the file counts as os.system.

What a function gives is not known either, except that it came over the network: whatever is read
from that did, too. So ``data = urlopen(address).read()`` can be told from other data where a later
line runs it.

What a name stands for is kept as a number with one bit for each known name. A file can give all of
them to a hundred thousand variables, for which sets would take gigabytes of memory.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from itertools import islice

from ..deadline import Deadline
from .py_names import (
    BUILTINS,
    CAPABILITIES,
    CODE_RUNNERS,
    COMMON_PARTS,
    GETTERS,
    IMPORTERS,
    KNOWN,
    LEADS_ELSEWHERE,
    MAX_PARTS,
    ONLY_IF_CALLED,
    TELLING,
    TEXT_HELPERS,
    UNREPORTED_MODULES,
    known_name,
    members,
    reaches_nobody,
    spellings,
)
from .schema import Capability
from .syntax_tree import STEPS_PER_CHECK, in_time

# A name and the attributes read from it: ``a.b.c`` is ("a", "b", "c"). The first part is "" if it
# is not a name but, for example, a string.
Chain = tuple[str, ...]
# In place of the name of a module: the package that the file is in.
RELATIVE = "."
# In place of an attribute: what a call gives, with and without arguments, and what a container
# holds, whatever the key.
CALLED = "(...)"
CALLED_EMPTY = "()"
ITEM = "[]"
# Something that was made from the part before it, and is only the same as to where it came from.
MADE_FROM = "<-"
# Something that has the part before it in it. Only followed for the environment variables.
HOLDS = "{...}"
_RESULTS = frozenset({CALLED, CALLED_EMPTY, ITEM, MADE_FROM})
# In place of a name: an object that can be any module.
ANY_MODULE = "*"
# In place of the name that is taken from a module: every one it has.
ALL = "*"
# In front of the names that expressions get.
EXPRESSIONS = ("#", "=")
# Longer chains are hardly ever met twice, and would only fill the cache.
_MAX_KEPT_PARTS = 8
# Where a chain is used, enough of them to show in addition to one for each block of code.
_MAX_ROWS = 5
# The same for a known name. It is more than a file is reported for, as some can be known already.
_MAX_ROWS_PER_NAME = 20

_ORDER = sorted(KNOWN)
_BIT = {name: 1 << index for index, name in enumerate(_ORDER)}
_BUILTIN_BITS = {name: _BIT[known] for name, known in BUILTINS.items() if known in _BIT}
_ATTRIBUTES = frozenset(part for name in KNOWN for part in name.split(".")[1:])
# Two more things a name can stand for. Whatever is read from them is one as well.
_FOREIGN = 1 << len(_ORDER)  # something from another file, of which nothing is known here
_CHOSEN = _FOREIGN << 1  # a module that is only chosen when the program runs
_UNKNOWN = _FOREIGN | _CHOSEN
# What has to do with the network, and stays with everything that is read from it.
_FETCHER = _CHOSEN << 1  # something that gets data when it is called
_CONNECTION = _FETCHER << 1  # something that only gets data through some of its methods
_FETCHED = _CONNECTION << 1
_ORIGINS = _FETCHER | _CONNECTION | _FETCHED
_NOT_NAMES = _UNKNOWN | _ORIGINS

_VARIABLES = _BIT["os.environ"] | _BIT["os.environb"]
_OS = _BIT["os"] | _BIT["posix"] | _BIT["nt"]
_BUILTINS = _BIT["builtins"]
_OBJECT = _BIT["builtins.object"]
# The names a module or function sees, by name; those of all modules are looked up the same way.
_NAMESPACE = _BIT["sys.modules"]
_GIVES_NAMESPACE = _BIT["builtins.globals"] | _BIT["builtins.locals"] | _BIT["builtins.vars"]
_REPORTED = sum(_BIT[name] for name in CAPABILITIES)
_CONNECTIONS = frozenset(
    {
        *("socket", "socket.socket", "socket.create_connection", "_socket", "ssl", "_ssl"),
        *("socketserver", "SocketServer", "http.server", "xmlrpc", "asyncio.start_server"),
        *("asyncio.open_connection", "multiprocessing.connection", "paramiko"),
        *("websocket", "websockets", "smtplib", "poplib", "imaplib", "ftplib", "telnetlib"),
    }
)
_ON_NETWORK = {name for name, found in CAPABILITIES.items() if found is Capability.NETWORK}
_GIVE_CONNECTION = sum(_BIT[name] for name in _ON_NETWORK & _CONNECTIONS)
_FETCH = sum(_BIT[name] for name in _ON_NETWORK - _CONNECTIONS)
_RECEIVES = frozenset({"recv", "recvfrom", "recvmsg", "recv_bytes", "makefile", "read", "readline"})
# Loading a module of these does nothing yet, so what is taken out of one is followed as well.
_MATTERS_WHEN_USED = sum(
    _BIT[name]
    for name, found in CAPABILITIES.items()
    if found in (Capability.NETWORK, Capability.PROCESS)
)
_LOOSE_CAPABILITIES = frozenset(
    {Capability.PROCESS, Capability.ENVIRONMENT, Capability.SYSTEM_INFO}
)
_DYNAMIC = frozenset({Capability.DYNAMIC_CODE, Capability.DYNAMIC_NAME})
# Attributes that lead to the same thing on any object.
_SPECIAL_ATTRIBUTES = {
    **dict.fromkeys(("__globals__", "func_globals", "f_globals", "f_locals"), _NAMESPACE),
    **dict.fromkeys(("__builtins__", "f_builtins"), _BUILTINS),
    **dict.fromkeys(("__base__", "__bases__", "__mro__", "mro"), _OBJECT),
}
TELLING_PARTS = frozenset(
    {"__dict__", *_ATTRIBUTES, *_SPECIAL_ATTRIBUTES, *TELLING, *LEADS_ELSEWHERE}
)
# They give all that a dictionary holds.
_DICTIONARY_METHODS = frozenset({"values", "items", "copy", "popitem"})
_MODULE_DICTIONARIES = frozenset(name for name in CAPABILITIES if name.endswith(".__dict__"))
_RUNS_TEXT = frozenset({"exec", "eval", "execfile"})
# What a call of one of these does is judged by its arguments.
JUDGED_BY_CALL = frozenset({*CODE_RUNNERS, *IMPORTERS, *GETTERS})


def _names(values: int) -> Iterator[str]:
    values &= ~_NOT_NAMES
    while values:
        lowest = values & -values
        yield _ORDER[lowest.bit_length() - 1]
        values ^= lowest


@lru_cache(maxsize=4096)
def _step(values: int, part: str) -> int:
    """What one attribute of ``values`` stands for."""
    if part == MADE_FROM:
        return _origin(values, part)
    if part == HOLDS:
        return values & _VARIABLES
    result = values & _UNKNOWN | _origin(values, part)
    if part == ITEM:
        # What is reported where it goes into a container is not reported again.
        return result | values & ~(_REPORTED | _NAMESPACE)
    if part in (CALLED, CALLED_EMPTY):
        if part == CALLED_EMPTY and values & _GIVES_NAMESPACE:
            result |= _NAMESPACE
        return result | values & _OBJECT
    if values & _NAMESPACE:
        result |= _CHOSEN  # sys.modules.values()
    if part in _ATTRIBUTES:
        for value in _names(values):
            result |= _BIT.get(f"{value}.{part}", 0)
    if (whole := values & _MATTERS_WHEN_USED) and not reaches_nobody(part):
        for value in _names(whole):  # requests.get is as good as all of requests
            if f"{value}.{part}" not in _BIT:
                result |= _BIT[value]
    return result


def _origin(values: int, part: str) -> int:
    """What is known of the network about one attribute of ``values``, or a call of them."""
    origin = values & _ORIGINS
    if values & _FETCH:
        origin |= _FETCHER
    if values & _GIVE_CONNECTION:
        origin |= _CONNECTION
    if part in TEXT_HELPERS:
        origin &= ~_FETCHER
    if origin & _FETCHER and part in (CALLED, CALLED_EMPTY):
        origin |= _FETCHED
    if origin & _CONNECTION and part in _RECEIVES:
        origin |= _FETCHED
    return origin


@lru_cache(maxsize=4096)
def _read(values: int, attributes: Chain) -> int:
    for part in attributes:
        if not values:
            break
        values = _step(values, part) | _SPECIAL_ATTRIBUTES.get(part, 0)
    return values


@lru_cache(maxsize=4096)
def _known(values: int, attributes: Chain) -> tuple[tuple[str, str, bool], ...]:
    """Each value that is reported, or whose attributes are: the value, the name under which it is
    reported and whether that name covers all the attributes."""
    found = []
    for value in _names(values):
        parts = value.split(".")
        if parts[-1] == "__dict__" and attributes and attributes[0] not in _DICTIONARY_METHODS:
            continue  # the name that is read says what it is
        if known := known_name([*parts, *attributes]):
            found.append((value, known, known.count(".") + 1 >= len(parts) + len(attributes)))
    return tuple(found)


def _fixed(chain: Chain) -> int:
    """What the chain stands for whatever its parts are bound to."""
    if len(chain) == 1:
        return _BUILTIN_BITS.get(chain[0], 0)
    if chain[0].startswith(EXPRESSIONS):  # each has a name of its own, which says nothing
        chain = ("", *chain[1:])
    return _fixed_parts(chain) if len(chain) <= _MAX_KEPT_PARTS else _find_fixed(chain)


def _find_fixed(chain: Chain) -> int:
    """The same for a chain with attributes."""
    values = _read(_BUILTIN_BITS.get(chain[0], 0), chain[1 : MAX_PARTS + 1])
    if not _SPECIAL_ATTRIBUTES.keys().isdisjoint(chain):
        for at in range(max(len(chain) - MAX_PARTS, 1), len(chain)):
            if special := _SPECIAL_ATTRIBUTES.get(chain[at]):
                values |= _read(special, chain[at + 1 :])
    for parts in islice(spellings(chain), 1, None):
        values |= _BIT.get(".".join(parts), 0)
    if known := TELLING.get(chain[-1]):
        values |= _BIT[known]
    elif chain[-1] in _RESULTS and (known := TELLING.get(chain[-2])):
        values |= _origin(_BIT[known], chain[-1])  # x.urlopen(...)
    return values


_fixed_parts = lru_cache(maxsize=4096)(_find_fixed)


def _plain(chain: Chain) -> Chain:
    """``os.__dict__["system"]`` is what ``os.system`` is."""
    if "__dict__" not in chain:
        return chain
    return tuple(p for p in chain if p != "__dict__") or ("",)


def _is_whole_dictionary(chain: Chain) -> bool:
    """Whether the chain is the dictionary of an object itself, and not something in it."""
    return chain[-1] == "__dict__" or (
        chain[-1] in _DICTIONARY_METHODS and chain[-2:-1] == ("__dict__",)
    )


@dataclass(frozen=True, slots=True)
class Load:
    """An import, as the file writes it."""

    level: int  # the number of dots in front: 0 looks in all folders, 1 in that of the file
    module: Chain  # with the name that is taken from it, if any; the last part can be ALL
    name: str | None  # what the file calls it


class Use(Enum):
    NAMED = "named"
    CALLED = "called"
    CALLED_EMPTY = "called without arguments"
    BOUND = "bound"  # only given another name, which is followed
    ASKED = "asked"  # only compared, or asked about
    DECLARED = "declared"  # the type of something, or what a class is made from
    KEY = "key"  # the last part is a string in brackets, which can also be the key of any data


_CALLS = (Use.CALLED, Use.CALLED_EMPTY)


@lru_cache(maxsize=4096)
def _one_of_each(names: frozenset[str]) -> tuple[tuple[Capability, str], ...]:
    return tuple({CAPABILITIES[name]: name for name in sorted(names, reverse=True)}.items())


@dataclass(slots=True)
class NameFlow:
    # Off if nobody looks at the arguments of calls: a call then counts like any other use.
    judges_calls: bool = True
    # Off if it makes no difference in which part of the file something is.
    keeps_rows: bool = True
    _values: dict[str, int] = field(
        default_factory=lambda: {module: _BIT[module] for module in UNREPORTED_MODULES}
    )
    _flows: dict[str, set[tuple[str, Chain]]] = field(default_factory=dict)
    # Names whose value is to be passed on. In a plain dictionary the first entry is found by going
    # over all that were taken out before it.
    _pending: OrderedDict[str, None] = field(default_factory=OrderedDict)
    _uses: dict[tuple[Chain, Use], dict[int, None]] = field(default_factory=dict)
    _bases: dict[str, dict[Chain, None]] = field(default_factory=dict)  # by class
    _imported: dict[str, dict[int, None]] = field(default_factory=dict)
    _reported: dict[str, dict[int, None]] = field(default_factory=dict)
    # Every import with the rows it is on, to follow it to the other files of the package.
    loads: dict[Load, set[int]] = field(default_factory=dict)
    _unresolved: dict[tuple[Chain, str, bool], dict[int, None]] = field(default_factory=dict)
    _open: dict[Chain, dict[int, None]] = field(default_factory=dict)
    # Names that an import from another file gives directly.
    _foreign: set[str] = field(default_factory=set)
    _all_foreign: bool = False
    _builds_packages: bool = False

    def bind(self, name: str, value: Chain) -> None:
        """``name`` can stand for what ``value`` does."""
        if value[-1] == "__dict__" and len(value) > 1:
            self._bind(name, value)
        self._bind(name, _plain(value))

    def _bind(self, name: str, value: Chain) -> None:
        if len(value) > MAX_PARTS:  # too long for a known name, but where it comes from counts
            self._flow(value[0], name, (ITEM,))
        # With more attributes than that after it, a part cannot lead to a known name.
        for at in range(max(len(value) - MAX_PARTS, 0), len(value)):
            if value[at] not in _RESULTS:
                self._flow(value[at], name, value[at + 1 :])
        self._add(name, _fixed(value))

    def hold(self, name: str, value: Chain) -> None:
        """``name`` is ``value``, or something that has it in it."""
        value = _plain(value)
        for at in range(max(len(value) - MAX_PARTS, 0), len(value)):
            if value[at] not in _RESULTS:
                self._flow(value[at], name, (*value[at + 1 :], HOLDS))
        self._add(name, _fixed(value) & _VARIABLES)

    def make_class(self, name: str, base: Chain) -> None:
        """``name`` is a class made from ``base``. This alone uses no network, but whatever uses
        the class does if it is one for connections."""
        self._bases.setdefault(name, {})[base] = None

    def _network_classes(self, deadline: Deadline) -> dict[str, str]:
        """The classes of this file that are made from one for connections, directly or through
        others, each with a name from ``CAPABILITIES`` that says from which."""
        found: dict[str, str] = {}
        made_from: dict[str, list[str]] = {}
        for name, bases in in_time(self._bases.items(), deadline):
            for base in bases:
                made_from.setdefault(base[0], []).append(name)
                if name not in found and not _reaches_nobody(base):
                    known = _ON_NETWORK.intersection(self._leads_to(base, Use.NAMED, 0))
                    if known:
                        found[name] = min(known)
        pending = list(found)
        while pending:
            name = pending.pop()
            for other in made_from.get(name, ()):
                if other not in found:
                    found[other] = found[name]
                    pending.append(other)
        return found

    def _flow(self, source: str, target: str, attributes: Chain) -> None:
        self._flows.setdefault(source, set()).add((target, attributes))
        if values := self._values.get(source):
            self._add(target, _read(values, attributes) if attributes else values)

    def _add(self, name: str, values: int) -> None:
        before = self._values.get(name, 0)
        if values & ~before:
            self._values[name] = before | values
            self._pending[name] = None

    def stands_for(self, chain: Chain) -> set[str]:
        """The known names that the chain can lead to, as far as they have been spread."""
        return set(_names(self._stands_for(chain)))

    def _stands_for(self, chain: Chain) -> int:
        chain = _plain(chain)
        values = _fixed(chain)
        for at in range(max(len(chain) - MAX_PARTS, 0), len(chain)):
            if standing := self._values.get(chain[at]):
                values |= _read(standing, chain[at + 1 :])
        return values

    def uses_network(self, deadline: Deadline) -> bool:
        self.spread(deadline)
        values = _FETCH | _GIVE_CONNECTION | _ORIGINS
        return any(found & values for found in self._values.values())

    def is_environment(self, chain: Chain) -> bool:
        """Whether it can be all environment variables, or something that holds them."""
        return bool(self._stands_for(chain) & _VARIABLES)

    def is_fetched(self, chain: Chain) -> bool:
        """Whether it can be data that came over the network."""
        return bool(self._stands_for(chain) & _FETCHED)

    def called(self, chain: Chain) -> set[str]:
        """The names from ``CAPABILITIES`` that a call can be reported under."""
        return set(self._leads_to(chain, Use.CALLED, 0))

    def is_certain(self, chain: Chain) -> bool:
        """Whether nothing from another file, of which nothing is known here, can be behind it."""
        return not self._all_foreign and not self._stands_for(chain) & _UNKNOWN

    def can_matter(self, attributes: Chain) -> bool:
        """Whether reading them can lead to a known name, whatever they are read from. Most keys
        and attributes that a string names are the program's own."""
        return any(part in TELLING_PARTS or part in self._values for part in attributes)

    def is_namespace(self, chain: Chain) -> bool:
        return bool(self._stands_for(chain) & _NAMESPACE)

    def can_hold_names(self, chain: Chain) -> bool:
        """Whether it can be the namespace of this file: also as an object from another one."""
        return bool(self._stands_for(chain) & (_NAMESPACE | _UNKNOWN))

    def use(self, chain: Chain, row: int, how: Use = Use.NAMED) -> None:
        if "__dict__" in chain:
            if len(chain) > 1 and _is_whole_dictionary(chain):
                self._note(self._uses, (chain, how), row)
            chain = _plain(chain)
        self._note(self._uses, (chain, how), row)

    def chains(self) -> Iterator[Chain]:
        """Everything that is used."""
        return (chain for chain, _ in self._uses)

    def report(self, known: str, row: int) -> None:
        """A name from ``CAPABILITIES`` that is used for certain."""
        self._note(self._reported, known, row)

    def unresolved(self, looked_in: Chain, row: int, function: str, is_key: bool = False) -> None:
        """``function`` looks up a name in an object, and which one is only known at run time."""
        self._note(self._unresolved, (_plain(looked_in), function, is_key), row)

    def leads_anywhere(self, looked_in: Chain, row: int) -> None:
        """The same, also if the name cannot be a known one: it can be that of a function in the
        package."""
        self._note(self._open, _plain(looked_in), row)

    def open_lookups(self) -> Iterator[tuple[Chain, int]]:
        """In what a function or class of the package can be looked up without its name, and on
        which row. For the variables of this file, the chain is ("",)."""
        for chain, rows in self._open.items():
            values = self._stands_for(chain)
            if values & _NAMESPACE:
                yield from ((("",), row) for row in rows)
            elif chain == ("",) or values & _UNKNOWN:
                chain = chain if chain[0] else ("=",)  # an object of which nothing is known
                yield from ((chain, row) for row in rows)

    def chosen_at_run_time(self, name: str) -> None:
        """``name`` can stand for any module."""
        self._add(name, _CHOSEN)

    def imports(self, module: Chain, row: int, name: str | None = None, level: int = 0) -> None:
        """A module, or something from one, is loaded, and called ``name`` if given.

        A relative one starts with ``RELATIVE``, and ``level`` says how many folders to go up.
        """
        written = module[1:] if level else module
        self.loads.setdefault(Load(level, written, name), set()).add(row)
        self._builds_packages |= module[0] in ("setuptools", "distutils")
        for parts in spellings(module):
            known = known_name(parts)
            if known:
                self._import(known, row)
            if name:
                self._add(name, _BIT.get(".".join(parts), 0))
                if known and known != ".".join(parts):  # from requests import get
                    self._add(name, _step(_BIT[known], parts[-1]))
        if known := TELLING.get(module[-1]):
            self._import(known, row)
            if name:
                self._add(name, _BIT[known])
        if name and ".".join(module) not in KNOWN:
            self._foreign.add(name)
            self._add(name, _FOREIGN)

    def _import(self, known: str, row: int) -> None:
        if known not in JUDGED_BY_CALL and known not in ONLY_IF_CALLED:
            self._imported.setdefault(known, {})[row] = None

    def imports_all(self, module: Chain, row: int, level: int = 0) -> None:
        """``from module import *``"""
        self.imports((*module, ALL), row, level=level)
        self.imports(module, row, level=level)
        self._all_foreign |= ".".join(module) not in KNOWN
        for parts in spellings(module):
            if (known := known_name(parts)) and _BIT[known] & _MATTERS_WHEN_USED:
                self.report(known, row)  # any name in the file can be from it
                for name in COMMON_PARTS.get(known, ()):
                    self._add(name, _BIT[known])
            shown = set()
            for name in members(".".join(parts)):
                known = ".".join((*parts, name))
                self._add(name, _BIT[known])
                capability = CAPABILITIES.get(known)
                if capability is not None and capability not in shown:
                    shown.add(capability)  # one of each is enough to say what it brings in
                    self._import(known, row)

    def spread(self, deadline: Deadline) -> None:
        """Pass on what names stand for to all the names that are bound to them."""
        steps = 0
        while self._pending:
            name, _ = self._pending.popitem(last=False)
            values = self._values[name]
            for target, attributes in self._flows.get(name, ()):
                steps += 1
                if steps % STEPS_PER_CHECK == 0:
                    if deadline.expired:
                        self._pending[name] = None
                    deadline.check()
                self._add(target, _read(values, attributes))

    def sightings(
        self, deadline: Deadline, block_of: Callable[[int], int] = lambda row: 0
    ) -> Iterator[tuple[str, int, bool]]:
        """Each known name, the row it is on and whether that is an import.

        A name that is used very often is not given for every row, but each block of code has at
        least one for everything it is capable of.
        """
        for known, rows in self._imported.items():
            for row in rows:
                yield known, row, True
        for known, rows in self._reported.items():
            for row in _to_show(rows, block_of):
                yield known, row, False
        self.spread(deadline)
        given_away = 0
        for chain, how in in_time(self._uses, deadline):
            if how is Use.NAMED:
                given_away |= self._stands_for(chain)
        if self._all_foreign:
            given_away |= _OS
        classes = self._network_classes(deadline)
        leads: dict[tuple[int, Use], frozenset[str]] = {}
        shown: dict[str, set[int]] = {}
        done: set[str] = set()  # names of which enough rows are known
        covered: set[tuple[int, Capability]] = set()
        for (chain, how), rows in in_time(self._uses.items(), deadline):
            # Thousands of variables can stand for the same hundreds of names.
            key = (self._stands_for(chain), how)
            if len(chain) > 1 or (known_names := leads.get(key)) is None:
                known_names = frozenset(self._leads_to(chain, how, given_away))
                if how is Use.DECLARED or _reaches_nobody(chain):
                    known_names -= _ON_NETWORK
                if len(chain) == 1:
                    leads[key] = known_names
            if chain[0] in classes and how is not Use.DECLARED:
                known_names |= {classes[chain[0]]}
            if not known_names:
                continue
            few = list(islice(rows, _MAX_ROWS))
            not_done = known_names - done
            for known in sorted(not_done):
                for row in few:
                    yield known, row, False
                found = shown.setdefault(known, set())
                found.update(few)
                if len(found) >= _MAX_ROWS_PER_NAME:
                    done.add(known)
            for row in _to_show(rows, block_of):
                for capability, known in _one_of_each(known_names):
                    if (at := (block_of(row), capability)) not in covered:
                        covered.add(at)
                        if row not in few or known not in not_done:
                            yield known, row, False
        for (chain, function, is_key), rows in in_time(self._unresolved.items(), deadline):
            values = self._stands_for(chain)
            if not is_key:
                values |= given_away & _OS
            # Looking up a name that is chosen at run time in a module chosen at run time, too,
            # can give anything. Any key of a dictionary is ordinary.
            if values & (_OS | _BUILTINS | (0 if is_key else _CHOSEN)):
                for row in _to_show(rows, block_of):
                    yield function, row, False

    def _leads_to(self, chain: Chain, how: Use, given_away: int) -> Iterable[str]:
        if len(chain) == 1 and how in _CALLS and chain[0] not in UNREPORTED_MODULES:
            # Nobody calls a module: it is something that was taken out of one.
            for module in _names(self._values.get(chain[0], 0) & (_OS | _BUILTINS)):
                yield f"{module}.__dict__"
        before = unknown = 0  # what the part before and all parts before stand for
        for at, part in enumerate(chain):
            values = self._values.get(part, 0)
            values |= _SPECIAL_ATTRIBUTES.get(part, 0) if at else _BUILTIN_BITS.get(part, 0)
            is_last = at == len(chain) - 1
            if values:
                for value, known, is_all in _known(values, chain[at + 1 : at + 1 + MAX_PARTS]):
                    # ``self.socket`` need not be the module, but ``self.os.system`` is what it
                    # says.
                    if not (at and known == value) and self._counts(
                        known, how if is_all else Use.NAMED, given_away
                    ):
                        yield known
            # The object can always be something else as well, unless a module explains the name.
            if at and not _step(before, part) & ~_NOT_NAMES:
                known = self._of_unknown(chain, at, how, unknown, given_away)
                if known and (
                    # Nobody has looked at what this one is given, as it is only known by its name.
                    (part in _RUNS_TEXT and how in _CALLS)
                    or self._counts(known, how if is_last else Use.NAMED, given_away)
                ):
                    yield known
            before = values
            unknown |= values & _UNKNOWN
        for parts in islice(spellings(chain), 1, None):
            known = known_name(parts)
            if known and known != "socket" and self._counts(known, how, given_away):
                yield known

    def _counts(self, known: str, how: Use, given_away: int) -> bool:
        if known in ONLY_IF_CALLED and known not in JUDGED_BY_CALL:
            return how in _CALLS
        if known in _MODULE_DICTIONARIES and how is not Use.NAMED:
            return False
        if how is Use.ASKED and CAPABILITIES[known] in _DYNAMIC:
            return False
        if known not in JUDGED_BY_CALL:
            return True
        if how in _CALLS:
            return not self.judges_calls and known in CODE_RUNNERS
        if known in ONLY_IF_CALLED:
            return False
        if known in CODE_RUNNERS:
            return True
        # Given to a function, these look up whatever it gives them in turn.
        return how is Use.NAMED and (known in IMPORTERS or bool(given_away & _OS))

    def _of_unknown(
        self, chain: Chain, at: int, how: Use, unknown: int, given_away: int
    ) -> str | None:
        """What an attribute of an object is, judged by its name and by what the object can be."""
        part = chain[at]
        is_last = at == len(chain) - 1
        is_key = how is Use.KEY and is_last
        known = f"os.{part}"
        capability = CAPABILITIES.get(known)
        if is_key:
            return known if given_away & _OS and capability is Capability.PROCESS else None
        if part in TELLING:
            return TELLING[part]
        if part == "spawn" and self._builds_packages and is_last and how is Use.CALLED:
            return "distutils.spawn.spawn"  # a method of every command of setup.py
        if part == "__subclasses__" and is_last and how is Use.CALLED:
            return "builtins.type.__subclasses__"  # of its argument: a class has no use for one
        is_foreign = chain[0] in self._foreign
        # platform.system() takes no argument, os.system() does not work without.
        if capability is not None and (part != "system" or how is not Use.CALLED_EMPTY):
            if given_away & _OS or is_foreign:
                return known if capability in _LOOSE_CAPABILITIES else None
            if unknown or given_away & _CHOSEN:
                return known if capability is Capability.PROCESS else None
        runs_text = is_last and part in _RUNS_TEXT
        if runs_text and (given_away & _BUILTINS or (is_foreign and how is Use.CALLED)):
            return f"builtins.{part}"
        return None

    def _note(self, where: dict, what: object, row: int) -> None:
        rows = where.setdefault(what, {})
        if self.keeps_rows or len(rows) < _MAX_ROWS:
            rows[row] = None


def _reaches_nobody(chain: Chain) -> bool:
    """Whether it can only be an error, a constant or a value of a network module, or something in
    one, as ``requests.codes.ok`` is."""
    *others, last = chain
    if reaches_nobody(last):
        return bool(others)  # a single name can be given to anything
    return len(others) > 1 and reaches_nobody(others[-1]) and last not in TELLING_PARTS


def _to_show(rows: Mapping[int, None], block_of: Callable[[int], int]) -> dict[int, None]:
    """The first rows, and the first one of every block."""
    first: dict[int, int] = {}
    for row in rows:
        first.setdefault(block_of(row), row)
    return dict.fromkeys((*islice(rows, _MAX_ROWS), *first.values()))
