"""What names can hold while ``js_reach`` follows the code of a file."""

from __future__ import annotations

import functools
from collections.abc import Iterable
from dataclasses import dataclass

from .js_known import CALLBACKS, CALLED, SOME, Names, is_data, is_followed, is_result_followed
from .js_outline import Call, Part, Step

_MAX_NAMES = 6  # that lead to something in a module


class Task:
    """One step of one scope. It is done again when something that it looked at has changed."""

    __slots__ = ("is_waiting", "scope", "step")

    def __init__(self, step: Step | View | Options | Use, scope: Scope) -> None:
        self.step = step
        self.scope = scope
        self.is_waiting = False


class Cell:
    """All that a name, an attribute or a result can be."""

    __slots__ = ("held", "readers", "sinks")

    def __init__(self, held: Iterable[Held] = ()) -> None:
        self.held: dict[Held, None] = dict.fromkeys(held)  # a set in a fixed order
        self.readers: dict[Task, None] = {}
        self.sinks: dict[Cell, None] = {}  # they get all that this one gets


class Thing:
    """An object, a list or a function of the code."""

    __slots__ = (
        *("bases", "depth", "fields", "grown", "is_list", "is_map", "is_prototype", "others"),
        *("some", "views"),
    )

    def __init__(self, depth: int = 0, *, is_list: bool = False, is_map: bool = False) -> None:
        self.fields: dict[str, Cell] = {}
        self.some = Cell()  # what it has under names that do not show
        self.others = Cell()  # objects that all fields of were copied from
        self.bases = Cell()  # prototypes
        self.grown = Cell()  # only its readers matter: they look at all fields
        # What is found under a name, also in ``others`` and ``bases``. None is for everything.
        self.views: dict[str | None, Cell] = {}
        self.is_list = is_list  # or a Map or Set
        self.is_map = is_map  # to go through one gives names and values
        self.is_prototype = False  # only what is made from it is used, and not the object itself
        self.depth = depth

    def cell(self, name: str) -> Cell:
        if (cell := self.fields.get(name)) is None:
            cell = self.fields[name] = Cell()
        return cell


@dataclass(frozen=True, slots=True, eq=False)
class View:
    """A step of its own, which fills one of the ``views`` of an object."""

    thing: Thing
    name: str | None
    cell: Cell


@dataclass(frozen=True, slots=True, eq=False)
class Options:
    """A step of its own, which calls the functions in the options of a request."""

    thing: Thing
    depth: int


@dataclass(frozen=True, slots=True, eq=False)
class Use:
    """A step of its own, which calls a method that JavaScript calls by itself."""

    thing: Thing
    name: str


class Function(Thing):
    """Code together with the names around it, or a class."""

    __slots__ = ("field_part", "home", "is_class", "part", "scope")

    def __init__(
        self,
        part: Part | None,
        scope: Scope,
        *,
        is_class: bool = False,
        fields: Part | None = None,
        home: Thing | None = None,
    ) -> None:
        super().__init__(scope.depth)
        self.part = part  # None for a class without a constructor
        self.scope = scope
        self.is_class = is_class
        self.field_part = fields
        self.home = home  # the prototype or class that a method is in, where "super" starts from


class Scope:
    """A part of the code while it runs, and the names in it.

    One scope can stand for many calls, which then get what each of them was given.
    """

    __slots__ = ("cells", "depth", "function", "given", "outer", "part", "rest", "result", "this")

    def __init__(
        self, part: Part, outer: Scope | None, function: Function | None, depth: int
    ) -> None:
        self.part = part
        self.outer = outer
        self.function = function
        self.depth = depth  # how many calls were told apart to get here
        self.cells: dict[str, Cell] = {}
        self.this = Cell()
        self.given: list[Cell] = []
        self.rest = Cell()  # given as any argument
        self.result = Cell()

    def cell(self, name: str) -> Cell:
        if (cell := self.cells.get(name)) is None:
            cell = self.cells[name] = Cell()
        return cell


@dataclass(frozen=True, slots=True)
class Outside:
    """Something that is not in the code, by its module and the names that lead to it there."""

    module: str
    names: Names = ()

    def get(self, name: str) -> Outside:
        names = self.names
        if not is_followed(self.module):
            # What its functions do is not known, but many have names that tell it.
            return Outside(self.module, (name,)) if name in CALLBACKS else self
        if is_data(self.module, names):
            return NOT_KNOWN
        if CALLED in names:
            # All that belongs to one result is taken for the same, as code can go on from there
            # for as long as it likes. Only the last name tells what a call does.
            names = names[: names.index(CALLED) + 1]
            if name == CALLED:
                return Outside(self.module, names)
        elif name == CALLED and not is_result_followed(self.module, names):
            return NOT_KNOWN
        return Outside(self.module, (*names, name)) if len(names) < _MAX_NAMES else NOT_KNOWN

    @property
    def result(self) -> Outside:
        return self.get(CALLED)

    @property
    def last(self) -> str:
        return self.names[-1] if self.names else ""

    def named(self, name: str) -> Outside:
        """Code that copies what an object has does it under the same names."""
        return Outside(self.module, (*self.names[:-1], name)) if self.last == SOME else self


@dataclass(frozen=True, slots=True)
class OneOfMany:
    """Something that ``thing`` has, under a name that does not show.

    That is how code copies all that an object has into another one. To look up a name there gives
    what the first object has under this name.
    """

    thing: Thing


@dataclass(frozen=True, slots=True)
class Accessor:
    """An attribute that a function gives."""

    function: Held


@dataclass(frozen=True, slots=True)
class Method:
    """A method that lists or functions have by themselves."""

    name: str
    of: Held | None = None  # for "call", "apply" and "bind"


@dataclass(frozen=True, slots=True, eq=False)
class Bound:
    """What ``bind`` gives."""

    function: Held
    this: Cell
    given: list[Cell]
    rest: Cell


@dataclass(frozen=True, slots=True)
class Taker:
    """A function that keeps what it is given, such as the "resolve" of a promise."""

    cell: Cell | None  # None if nobody looks at what it gets


Held = str | Outside | Thing | OneOfMany | Accessor | Method | Bound | Taker
NOT_KNOWN = Outside(SOME)  # a text, a number or anything else
GLOBAL = Outside("")
REQUIRE = Outside("", ("require",))


@dataclass(frozen=True, slots=True)
class Site:
    """Where a function is called."""

    call: Call
    scope: Scope
    is_new: bool = False


class Given:
    """The arguments of a call."""

    def __init__(self, each: list[Iterable[Held]], rest: Iterable[Held] = ()) -> None:
        self.each = each
        self.rest = rest  # these can be at any place after the others

    @functools.cached_property
    def content(self) -> tuple[frozenset[Held], ...]:
        """To tell whether another call gets the same. Only for one that is complete."""
        return (*map(frozenset, self.each), frozenset(self.rest))

    def at(self, number: int) -> list[Held]:
        held = list(self.each[number]) if number < len(self.each) else []
        return [*held, *self.rest]

    def all(self) -> list[Held]:
        return [*(held for part in self.each for held in part), *self.rest]

    def after(self, count: int) -> Given:
        return Given(self.each[count:], self.rest)
