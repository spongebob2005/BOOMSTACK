"""The parts of one Python file that run at different times, and what each of them leads to.

Loading a file runs all of it except the bodies of functions, and what is below
``if __name__ == "__main__"``. Those are kept apart here as blocks. Which of them run is decided
once all files of a package are known (``py_reach``), by the names that running code uses: a
function that is only given to another one, as in ``Thread(target=run)``, counts as called.

Blocks are told apart by their rows, as everything found in a file has one. A function written on a
single line shares its row with what is around it, and counts as part of that.

What is used is kept as text. A plain name is looked up in the block and those around it, and one
that starts with "." is an attribute of any object. "#" and "=" start the names that ``py_ast``
gives to expressions, "@" the number of a block of the same file, and "?" a name of which only the
value is taken, which can still run a property. After "()" comes the name of something that was
called to get an object, and after "**" that of something in which the code looks up a name that
only shows when it runs. "::g:K" is the attribute "g" of "K", which can be a method.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from itertools import chain as chained
from sys import intern

from .py_flow import CALLED, CALLED_EMPTY, EXPRESSIONS, ITEM, Chain, Load

TOP = 0  # the block that runs when the file is loaded
OBJECT = "()"
ANY_OF = "**"
HOLDER = "::"
_PREFIX_STARTS = frozenset(prefix[0] for prefix in (OBJECT, ANY_OF, HOLDER))
_SAME_FUNCTION = ("__call__", "__func__")  # attributes of a function that do what it does


@dataclass(slots=True)
class Block:
    """Rows that do not run with those around them."""

    name: str  # of the function; "" for the block below ``if __name__ == "__main__"``
    first: int
    last: int
    # What only exists in this block, and in those inside it.
    names: dict[str, list[str]] = field(default_factory=dict)  # with what they are bound to
    own: set[str] = field(default_factory=set)  # those that are never the ones around it
    functions: dict[str, list[int]] = field(default_factory=dict)
    classes: dict[str, list[int]] = field(default_factory=dict)
    around: int = TOP


@dataclass(slots=True)
class Class:
    name: str
    first: int
    last: int
    bases: tuple[Chain, ...]
    methods: dict[str, list[int]] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Decorated:
    """A function or class that is given to something as soon as it is defined."""

    name: str
    decorators: tuple[str, ...]  # the last part of the name of each
    row: int
    body: int | None = None  # where that of a function starts, if it is a block


class Outline:
    """Collected while a file is read. ``close`` works out the rest."""

    def __init__(self) -> None:
        self.blocks: list[Block] = [Block("", 0, 0)]
        self.classes: list[Class] = []
        self.decorated: list[Decorated] = []
        self.loads: list[tuple[Load, frozenset[int]]] = []  # with the blocks each one is in
        # Names at the top level that are only ever given a constant.
        self.constants: frozenset[str] = frozenset()
        self.has_documentation = False
        # What attributes and expressions are bound to, and in which block.
        self.shared: dict[str, tuple[tuple[int, str], ...]] = {}
        # Names that a function sets outside of itself, with "global" or "nonlocal".
        self.set_outside: set[str] = set()
        # Functions and classes of any size, methods, and variables outside of functions.
        self.defined: set[str] = set()
        self.set_attributes: set[str] = set()
        # Whether it gets itself from "sys.modules", so that its functions are attributes.
        self.uses_itself = False
        self._bound: dict[tuple[str, int], set[str]] = {}
        self._uses: dict[int, set[str]] = {}
        self._used: list[str] = [""]
        self._calls: dict[int, set[str]] = {}
        self._called: list[str] = [""]
        self._call_rows: list[tuple[int, int]] = []  # the first and last of each
        self.idle_calls: set[int] = set()  # rows of calls that do nothing by themselves
        self._starts: list[int] = [0]
        self._at: list[int] = [TOP]
        self._in_class: list[bool] = [False]
        self._assigned: list[tuple[str, int]] = []

    # What the reader of the file tells

    def function(self, name: str, first: int, last: int, parameters: Iterable[str] = ()) -> None:
        """``first`` is where its body starts, as the lines above it run with those around it."""
        self.blocks.append(Block(name, first, last, own=set(parameters)))

    def main(self, first: int, last: int) -> None:
        self.blocks.append(Block("", first, last))

    def class_(self, name: str, first: int, last: int, bases: Iterable[Chain]) -> None:
        self.classes.append(Class(name, first, last, tuple(bases)))

    def use(self, chain: Chain, row: int) -> None:
        """A name that is called or given to something, with its attributes."""
        names = self._uses.setdefault(row, set())
        names.update(_parts(chain))

    def call(self, chain: Chain, first: int, last: int, *, is_idle: bool = False) -> None:
        """What a call on these rows calls, or gives to a function that calls it."""
        self._calls.setdefault(first, set()).add(_last_name(chain))
        if is_idle:
            self.idle_calls.add(first)
            return
        if not self._call_rows or last > self._call_rows[-1][1] or first < self._call_rows[-1][0]:
            self._call_rows.append((first, last))  # and not those inside of the one before

    def read(self, chain: Chain, row: int) -> None:
        """A chain that is only given another name, or a line of its own."""
        if chain:
            names = self._uses.setdefault(row, set())
            names.update(intern(f"?{part}") for part in chain if part.isidentifier())

    def use_any_of(self, chain: Chain, row: int) -> None:
        """Something in ``chain`` is used, and nobody knows what. ("",) is this file, and
        ("=",) anything."""
        self._uses.setdefault(row, set()).add(f"{ANY_OF}{_last_name(chain)}")

    def assign(self, name: str, row: int) -> None:
        """A statement gives ``name`` a value, which makes it a variable of its function."""
        self._assigned.append((name, row))

    def bind(self, name: str, value: Chain | None, row: int) -> None:
        """``name`` can stand for ``value``, or for something that is not in the code."""
        sources = self._bound.setdefault((name, row), set())
        if value is None:
            return
        if "__dict__" in value[1:]:
            sources.add(f"{ANY_OF}{_last_name(value[: value.index('__dict__', 1)])}")
            return
        is_object = value[1:] and value[-1] in (CALLED, CALLED_EMPTY)
        if is_object:
            value = value[:-1]
        if last := _last_name(value):
            sources.add(f"{OBJECT}{last}" if is_object else last)
        if value[1:] and value[-1] in _SAME_FUNCTION:
            value = value[:-1]
            sources.update(filter(None, [_last_name(value)]))
        if value[1:] and value[-1].isidentifier() and not is_object:
            sources.update(f"{HOLDER}{value[-1]}:{part}" for part in _parts(value[:-1]))

    def repeat(self, rows: Mapping[int, Iterable[int]]) -> None:
        """What was found on a row is also on others, as they run the same text."""
        bound: dict[int, list[str]] = {}
        for name, row in self._bound:
            if row in rows:
                bound.setdefault(row, []).append(name)
        for first, others in rows.items():
            for row in others:
                self._uses.setdefault(row, set()).update(self._uses.get(first, ()))
                self._calls.setdefault(row, set()).update(self._calls.get(first, ()))
                for name in bound.get(first, ()):
                    self._bound.setdefault((name, row), set()).update(self._bound[name, first])

    # What follows from it

    def close(self, loads: dict[Load, set[int]], *, is_whole: bool = False) -> None:
        """Assign everything to its block. With ``is_whole``, all of the file counts as one."""
        top = self.blocks[TOP]
        if is_whole:
            for number, found in enumerate(self.classes):
                top.classes.setdefault(found.name, []).append(number)
            self.use_all(source for sources in self._bound.values() for source in sources)
        else:
            self._nest()
        self.loads = [
            (load, frozenset(self.block_of(row) for row in rows)) for load, rows in loads.items()
        ]
        self.defined.update(name for name, row in self._assigned if self.block_of(row) == TOP)
        used: list[set[str]] = [set() for _ in self.blocks]
        for row, names in self._uses.items():
            used[self.block_of(row)] |= names
        called: list[set[str]] = [set() for _ in self.blocks]
        for row, names in self._calls.items():
            called[self.block_of(row)] |= names
        if not is_whole:
            self._keep_bound(used)
            self._find_uses_in_classes(used)
        self._uses.clear()
        self._bound.clear()
        self._assigned.clear()
        self._calls.clear()
        # One text for each block takes a fraction of the memory of the sets.
        self._used = [" ".join(sorted(names)) for names in used]
        self._called = [" ".join(sorted(names)) for names in called]

    def use_all(self, names: Iterable[str]) -> None:
        self._uses.setdefault(0, set()).update(names)

    def _keep_bound(self, used: list[set[str]]) -> None:
        """Give the names in each block what they are bound to, as far as anything uses it.
        Another file can use variables of the top level, and attributes."""
        for name, row in self._assigned:
            at = bisect_right(self._starts, row) - 1
            if name not in self.set_outside and not self._in_class[at]:
                self.blocks[self._at[at]].own.add(name)
        given: dict[str, dict[tuple[int, str], None]] = {}
        shared: dict[str, dict[tuple[int, str], None]] = {}
        for (name, row), sources in self._bound.items():
            number = TOP if name in self.set_outside else self.block_of(row)
            where = shared if name.startswith(EXPRESSIONS) else given
            found = where.setdefault(name, {})
            for source in sorted(sources) if len(sources) > 1 else sources:
                found[number, source] = None
        pending = [_without_prefix(name) for names in used for name in names]
        pending += (name for name, found in given.items() if any(at == TOP for at, _ in found))
        pending += (f".{name}" for name in self.set_attributes)
        done: set[str] = set()
        while pending:
            name = pending.pop()
            if name in done:
                continue
            done.add(name)
            is_attribute = name.startswith(".")
            found = (shared if name.startswith(EXPRESSIONS) else given).get(name.lstrip("."), {})
            pending += [_without_prefix(source) for _, source in found]
            if is_attribute or name in shared:
                self.shared[name] = tuple(found)
                continue
            for number, source in found:
                self.blocks[number].names.setdefault(name, []).append(source)

    def _find_uses_in_classes(self, used: list[set[str]]) -> None:
        """The body of a class sees its methods as plain names, and code outside of it does not."""
        rows = sorted(self._uses)
        for found in self.classes:
            if not found.methods:
                continue
            block = self.block_of(found.first)
            for row in rows[bisect_left(rows, found.first) : bisect_right(rows, found.last)]:
                if self.block_of(row) == block:
                    for name in self._uses[row] & found.methods.keys():
                        used[block].update(f"@{method}" for method in found.methods[name])

    def block_of(self, row: int) -> int:
        return self._at[bisect_right(self._starts, row) - 1]

    def used_in(self, block: int) -> Iterator[str]:
        return iter(self._used[block].split())

    def given_names_in(self, block: int) -> Iterator[str]:
        """What its variables stand for."""
        return chained.from_iterable(self.blocks[block].names.values())

    def called_in(self, block: int) -> Iterator[str]:
        return iter(self._called[block].split())

    def outside_of_calls(self, rows: Iterable[int]) -> frozenset[int]:
        """Those of the rows on which nothing is called or given to a call, idle calls aside. Can be
        asked once."""
        found = set()
        calls = iter(sorted(self._call_rows))
        self._call_rows = []
        end = -1
        first, last = next(calls, (None, -1))
        for row in sorted(rows):
            while first is not None and first <= row:
                end = max(end, last)
                first, last = next(calls, (None, -1))
            if row > end:
                found.add(row)
        return frozenset(found)

    def _nest(self) -> None:
        """Find the block of every row, what is around it, and the class of every method."""
        parts: list[tuple[int, int, int, bool]] = [
            (block.first, -block.last, number, False)
            for number, block in enumerate(self.blocks)
            if number
        ]
        parts += [
            (found.first, -found.last, number, True) for number, found in enumerate(self.classes)
        ]
        around: list[tuple[int, int, bool]] = []  # the last row, the number and whether a class
        numbers = [TOP]
        for first, last, number, is_class in sorted(parts):
            while around and around[-1][0] < first:
                self._leave(around, numbers)
            outer = self.blocks[numbers[-1]]
            if is_class:
                outer.classes.setdefault(self.classes[number].name, []).append(number)
            else:
                block = self.blocks[number]
                block.around = numbers[-1]
                if around and around[-1][2]:
                    methods = self.classes[around[-1][1]].methods
                    methods.setdefault(block.name, []).append(number)
                elif block.name:
                    if block.name in self.set_outside:
                        outer = self.blocks[TOP]
                    outer.functions.setdefault(block.name, []).append(number)
                numbers.append(number)
            self._start(first, numbers[-1], is_class)
            around.append((-last, number, is_class))
        while around:
            self._leave(around, numbers)

    def _leave(self, around: list[tuple[int, int, bool]], numbers: list[int]) -> None:
        last, _, is_class = around.pop()
        if not is_class:
            numbers.pop()
        self._start(last + 1, numbers[-1], bool(around) and around[-1][2])

    def _start(self, row: int, block: int, in_class: bool) -> None:
        if row <= self._starts[-1]:  # two of them end together
            self._at[-1], self._in_class[-1] = block, in_class
        else:
            self._starts.append(row)
            self._at.append(block)
            self._in_class.append(in_class)


def split_prefix(name: str) -> tuple[str, str]:
    """What stands for the use of a name, and the name."""
    if name.startswith(HOLDER):
        end = name.index(":", len(HOLDER)) + 1
        return name[:end], name[end:]
    if name.startswith((OBJECT, ANY_OF)):
        return name[:2], name[2:]
    return "", name


def _without_prefix(name: str) -> str:
    return split_prefix(name)[1] if name[:1] in _PREFIX_STARTS else name


def _parts(chain: Chain) -> Iterator[str]:
    """The first name in the chain, and the attributes behind it."""
    for at, part in enumerate(chain):
        if at and part.isidentifier():
            yield intern(f".{part}")
        elif not at and (part.isidentifier() or part.startswith(EXPRESSIONS)):
            yield part


def _last_name(chain: Chain) -> str:
    """What the chain ends with, or "" if that says nothing."""
    # What a container holds, and the dictionary of an object, stand for the thing itself.
    while chain[1:] and chain[-1] in (ITEM, "__dict__"):
        chain = chain[:-1]
    if len(chain) == 1:
        return chain[0]
    return f".{chain[-1]}" if chain[-1].isidentifier() else ""
