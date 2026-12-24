"""What the names in one Python file stand for.

``import os as o``, ``run = o.system`` and ``self.o = os`` give a module or function another name,
and code that hides does little else. The analysers hand over every binding and every use they find;
once the whole file is read, ``sightings`` says which known names (``py_names``) the uses lead to.

The answer leans to one side: a name counts as everything it is bound to anywhere in the file,
whatever the order, the function or the branch, and attributes count by name whatever the object.
Not followed are values that pass through calls or containers. If ``os`` goes into one, every
``x.system`` in the file counts as os.system.

What a name stands for is kept as a number with one bit for each known name. A file can give all of
them to a hundred thousand variables, for which sets would take gigabytes of memory.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from itertools import islice

from ..deadline import Deadline
from .py_names import (
    CAPABILITIES,
    KNOWN,
    MAX_PARTS,
    TELLING,
    UNREPORTED_MODULES,
    known_name,
    members,
    spellings,
)
from .schema import Capability
from .syntax_tree import STEPS_PER_CHECK, in_time

# A name and the attributes read from it: ``a.b.c`` is ("a", "b", "c"). The first part is "" if it
# is not a name but, for example, the result of a call.
Chain = tuple[str, ...]
# In place of the name of a module: the package that the file is in.
RELATIVE = "."
# Where a chain is used, enough of them to show.
_MAX_ROWS = 5

_ORDER = sorted(KNOWN)
_BIT = {name: 1 << index for index, name in enumerate(_ORDER)}
_ATTRIBUTES = frozenset(part for name in KNOWN for part in name.split(".")[1:])
_LOOSE_MODULES = _BIT["os"] | _BIT["posix"] | _BIT["nt"]
_LOOSE_CAPABILITIES = frozenset(
    {Capability.PROCESS, Capability.ENVIRONMENT, Capability.SYSTEM_INFO}
)


def _names(values: int) -> Iterator[str]:
    while values:
        lowest = values & -values
        yield _ORDER[lowest.bit_length() - 1]
        values ^= lowest


@lru_cache(maxsize=1024)
def _read(values: int, attributes: Chain) -> int:
    """What the attributes of ``values`` stand for."""
    if not attributes:
        return values
    if attributes[0] not in _ATTRIBUTES:
        return 0
    result = 0
    for value in _names(values):
        result |= _BIT.get(".".join((value, *attributes)), 0)
    return result


@lru_cache(maxsize=1024)
def _known(values: int, attributes: Chain) -> tuple[tuple[str, str], ...]:
    """Each value whose attributes, or which itself, is reported, and under which name."""
    found = ((value, known_name([*value.split("."), *attributes])) for value in _names(values))
    return tuple((value, known) for value, known in found if known)


class Use(Enum):
    NAMED = "named"
    CALLED = "called"
    CALLED_EMPTY = "called without arguments"
    BOUND = "bound"  # only given another name, which is followed


@dataclass(slots=True)
class NameFlow:
    _values: dict[str, int] = field(
        default_factory=lambda: {
            "open": _BIT["builtins.open"],
            "__builtins__": _BIT["builtins"],
            **{module: _BIT[module] for module in UNREPORTED_MODULES},
        }
    )
    _flows: dict[str, set[tuple[str, Chain]]] = field(default_factory=dict)
    _uses: dict[tuple[Chain, Use], dict[int, None]] = field(default_factory=dict)
    _imported: dict[str, dict[int, None]] = field(default_factory=dict)
    # Names from other files, of which nothing is known here.
    _foreign: set[str] = field(default_factory=set)
    _all_foreign: bool = False

    def bind(self, name: str, value: Chain) -> None:
        """``name`` can stand for what ``value`` does."""
        # With more attributes than that after it, a part cannot lead to a known name.
        for at in range(max(len(value) - MAX_PARTS, 0), len(value)):
            self._flows.setdefault(value[at], set()).add((name, value[at + 1 :]))
        for parts in islice(spellings(value), 1, None):
            self._stands_for(name, parts)

    def use(self, chain: Chain, row: int, how: Use = Use.NAMED) -> None:
        rows = self._uses.setdefault((chain, how), {})
        if len(rows) < _MAX_ROWS:
            rows[row] = None

    def imports(self, module: Chain, row: int, name: str | None = None) -> None:
        """A module, or something from one, is loaded, and called ``name`` if given."""
        for parts in spellings(module):
            if known := known_name(parts):
                self._imported.setdefault(known, {})[row] = None
            if name:
                self._stands_for(name, parts)
        if known := TELLING.get(module[-1]):
            self._imported.setdefault(known, {})[row] = None
        if name and ".".join(module) not in KNOWN:
            self._foreign.add(name)

    def imports_all(self, module: Chain, row: int) -> None:
        """``from module import *``"""
        self.imports(module, row)
        self._all_foreign |= ".".join(module) not in KNOWN
        for parts in spellings(module):
            shown = set()
            for name in members(".".join(parts)):
                self._stands_for(name, [*parts, name])
                known = ".".join((*parts, name))
                capability = CAPABILITIES.get(known)
                if capability is not None and capability not in shown:
                    shown.add(capability)  # one of each is enough to say what it brings in
                    self._imported.setdefault(known, {})[row] = None

    def _stands_for(self, name: str, parts: list[str]) -> None:
        if bit := _BIT.get(".".join(parts)):
            self._values[name] = self._values.get(name, 0) | bit

    def sightings(self, deadline: Deadline) -> Iterator[tuple[str, int, bool]]:
        """Each known name, the row it is on and whether that is an import."""
        for known, rows in self._imported.items():
            for row in rows:
                yield known, row, True
        self._spread(deadline)
        loose = self._all_foreign or any(
            how is Use.NAMED and self._values.get(chain[-1], 0) & _LOOSE_MODULES
            for chain, how in in_time(self._uses, deadline)
        )
        for (chain, how), rows in in_time(self._uses.items(), deadline):
            for known in sorted(set(self._leads_to(chain, how, loose))):
                for row in rows:
                    yield known, row, False

    def _spread(self, deadline: Deadline) -> None:
        pending = dict.fromkeys(self._values)  # names whose value has yet to be passed on
        steps = 0
        while pending:
            name = next(iter(pending))
            del pending[name]
            for target, attributes in self._flows.get(name, ()):
                steps += 1
                if steps % STEPS_PER_CHECK == 0:
                    deadline.check()
                before = self._values.get(target, 0)
                after = before | _read(self._values[name], attributes)
                if after != before:
                    self._values[target] = after
                    pending[target] = None

    def _leads_to(self, chain: Chain, how: Use, loose: bool) -> Iterable[str]:
        before = 0  # what the part before stands for
        for at, part in enumerate(chain):
            values = self._values.get(part, 0)
            for value, known in (
                _known(values, chain[at + 1 : at + 1 + MAX_PARTS]) if values else ()
            ):
                # ``self.socket`` need not be the module, but ``self.os.system`` is what it says.
                if at and known == value:
                    continue
                if known != "builtins.open" or how in (Use.CALLED, Use.CALLED_EMPTY):
                    yield known
            if at and not before:
                if part in TELLING:
                    yield TELLING[part]
                elif loose or chain[0] in self._foreign:
                    known = f"os.{part}"
                    # platform.system() takes no argument, os.system() does not work without.
                    fits = part != "system" or how is not Use.CALLED_EMPTY
                    if CAPABILITIES.get(known) in _LOOSE_CAPABILITIES and fits:
                        yield known
            before = values
        for parts in islice(spellings(chain), 1, None):
            if (known := known_name(parts)) and known != "socket":
                yield known
