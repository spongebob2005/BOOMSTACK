"""Finds out what the code of a JavaScript file does as soon as the file is loaded.

Loading a file runs what stands outside of its functions, and the functions that this calls. To see
which those are, the code is followed with all values that each name can have: the functions of the
file, what modules export, and texts. This goes on until nothing new turns up. It is known as a
points-to analysis (Andersen, 1994), here with the call graph built on the way.

The order of steps and conditions are left aside, so a name has all its values at once, and what is
found here can run but does not have to. To keep the helpers of compilers and bundlers from mixing
up all that goes through them, a short function is followed once for each place that calls it.

Only what is plainly called counts. A handler for the requests to a server, or a function that an
unknown library is given, is not. Nothing of the code is run to find out.
"""

from __future__ import annotations

import bisect
import functools
import re
from collections import Counter, deque
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Set, Sized
from dataclasses import dataclass, field
from typing import Concatenate, ParamSpec

from ..deadline import NO_DEADLINE, Deadline, OutOfTime
from .js_known import (
    CALLBACKS,
    CALLED,
    CALLED_BY_ITSELF,
    HANDING_OVER,
    HAPPENING,
    HAPPENING_TO_PROCESS,
    HAPPENING_TO_SERVERS,
    LIST_CALLBACKS,
    LISTENING,
    PROMISE_CALLBACKS,
    PROXY_CALLS,
    PROXY_LOOKS,
    RUNS_STEPS,
    SOME,
    STREAM_METHODS,
    TIMERS,
    calls_given,
    can_be_waited_for,
    connects,
    goes_on,
    is_called_there,
    is_compiler_helper,
    is_kept_for_requests,
    is_server,
    starts_program,
    uses_options,
)
from .js_nodes import JAVASCRIPT, as_node_reads, function_code
from .js_outline import (
    SENT,
    Argument,
    Assign,
    Call,
    Do,
    Each,
    Get,
    Itself,
    Load,
    Make,
    MakeClass,
    MakeObject,
    Name,
    OneOf,
    Part,
    Return,
    Sum,
    Super,
    This,
    Unknown,
    Value,
    whole_file,
)
from .js_texts import MAX_CHARS, METHODS, after_call, decoded, from_codes, unescaped
from .js_values import (
    GLOBAL,
    NOT_KNOWN,
    REQUIRE,
    Accessor,
    Bound,
    Cell,
    Function,
    Given,
    Held,
    Method,
    OneOfMany,
    Options,
    Outside,
    Scope,
    Site,
    Taker,
    Task,
    Thing,
    Use,
    View,
)
from .syntax_tree import SourceParser
from .urls import data_url_code, is_data_url

_MAX_STEPS = 100_000  # for one file, which takes about three seconds
_MAX_NESTED = 30  # functions that call what they are given, lists in lists and so on
_MAX_WRAPPED = 4  # "bind" of what "bind" gave
_MAX_HELD = 400  # values of one name
_MAX_TEXTS = 40  # among them
_MAX_COMBINED = 20  # texts that one sum can give
_MAX_GROWN = 5  # times that one place makes texts that it did not make before
_MAX_MADE = 10_000  # texts that one file puts together
_MAX_PIECES = 100  # of a text that is split, kept in their order
_MAX_SCOPES = 20_000
_MAX_DEPTH = 3  # calls in calls that are told apart
_MAX_SCOPES_OF_ONE = 100  # function, for calls in calls
_MAX_SHORT_CHARS = 2_000  # of a function that is followed for each place that calls it
_MAX_ARGUMENTS = 50
_MAX_OPTIONS_DEPTH = 3  # {hooks: {beforeRequest: [...]}}
_MAX_ROUNDS = 200
_MAX_CODE_DEPTH = 3  # texts with code in texts with code
_STEPS_PER_CHECK = 256
_VALUES_PER_STEP = 30

_GLOBAL_OBJECTS = frozenset({"globalThis", "global", "window", "self"})
_NOTHING = frozenset({"undefined", "NaN", "Infinity"})
_LIST_CLASSES = frozenset({"Array", "Map", "Set", "WeakMap", "WeakSet"})
_REQUIRING = frozenset({"require", "_load", "getBuiltinModule", "importActual", "requireActual"})
_RUNS_TEXT = frozenset({"runInThisContext", "runInNewContext", "runInContext", "Script"})
_ITERATORS = frozenset({"Symbol.iterator", "Symbol.asyncIterator"})
_SAME_LIST = frozenset({"reverse", "sort", "values", "fill", "copyWithin"}) | _ITERATORS
_PARTS_OF_LIST = frozenset(
    {"filter", "slice", "splice", "toSorted", "toReversed", "toSpliced", "flat", "with"}
    | {"take", "drop", "toArray"}
)
_ONE_OF_LIST = frozenset({"pop", "shift", "at", "find", "findLast"})
_ADDS_TO_LIST = frozenset({"push", "unshift", "add"})
# After these, no place in the list is what it was.
_MOVES_IN_LIST = frozenset({"shift", "unshift", "splice", "sort", "reverse", "copyWithin"})
# They also put the arguments behind this many into the list.
_PUTS_BEHIND = {"splice": 2, "toSpliced": 2, "with": 1}
_LIST_METHODS = (
    _SAME_LIST
    | _PARTS_OF_LIST
    | _ONE_OF_LIST
    | _ADDS_TO_LIST
    | LIST_CALLBACKS
    | {"concat", "get", "set", "keys", "entries", "join", "next"}
)
_WAYS_TO_CALL = frozenset({"call", "apply", "bind"})
_REFLECT = Outside("", ("Reflect",))  # has an "apply" of its own
_PROTOTYPE = Outside("", ("Function", "prototype"))
_SHOWN_BY_NODE = Outside("util", ("inspect", "custom"))
_EVERYTHING = Outside("", ("prototype",))  # stands for the prototypes of all lists, texts and so on
_MAKES_FUNCTIONS = Outside("", ("Function",))
# No attribute of the code is called like this.
_EVENT = " on "
_ANY = " any"
_ANY_EVENT = " on any"
_EACH = " each"  # what an object gives that has an iterator
_CALLED = " called"  # the names of its methods that JavaScript calls by itself
# In "util": what comes out does the same as the function that was given.
_GIVES_BACK = frozenset({"promisify", "callbackify", "deprecate"})

# What is asked when nothing else is left to follow, in this order.
_NO_RECEIVER, _NO_NAME, _NOT_THERE = range(3)


@dataclass(slots=True)
class Reached:
    """What loading a file does."""

    connects: dict[int, str] = field(default_factory=dict)  # where, and what is called there
    starts: dict[int, str] = field(default_factory=dict)
    made: dict[str, int] = field(default_factory=dict)  # texts put together or decoded, and where
    is_cut: bool = False  # there can be more
    steps: int = 0  # that it took to find out
    _ran: set[int] = field(repr=False, default_factory=set)  # parts, by their id
    # The file, which is under None, and the texts with code that ran.
    _files: dict[str | None, list[Part]] = field(repr=False, default_factory=dict)
    _spans: dict[str | None, list[_Spans]] = field(repr=False, default_factory=dict)

    def texts(self) -> list[tuple[str, int]]:
        """The code that it has in texts and runs, each with the place where that happens."""
        return [(text, parts[0].file.at) for text, parts in self._files.items() if text is not None]

    def runs(self, at: int, text: str | None = None) -> bool:
        """Whether the code at this byte runs, of the file or of one of ``texts``."""
        if (spans := self._spans.get(text)) is None:
            files = self._files.get(text, ())
            spans = self._spans[text] = [_Spans(root, self._ran) for root in files]
        return any(each.runs(at) for each in spans)


class _Spans:
    """Where code that runs begins and ends."""

    def __init__(self, root: Part, ran: Set[int]) -> None:
        self._starts: list[int] = []
        self._runs: list[bool] = []
        around: list[tuple[int, bool]] = []  # the end of each, and whether it runs
        for start, end, runs in sorted(_parts_in(root, ran), key=lambda p: (p[0], -p[1])):
            self._leave(around, start)
            self._starts.append(start)
            self._runs.append(runs)
            around.append((end, runs))
        self._leave(around, None)

    def _leave(self, around: list[tuple[int, bool]], at: int | None) -> None:
        while around and (at is None or around[-1][0] <= at):
            end, _ = around.pop()
            self._starts.append(end)
            self._runs.append(bool(around) and around[-1][1])

    def runs(self, at: int) -> bool:
        index = bisect.bisect_right(self._starts, at) - 1
        return index >= 0 and self._runs[index]


def _parts_in(root: Part, ran: Set[int]) -> Iterator[tuple[int, int, bool]]:
    pending = [root]
    while pending:
        part = pending.pop()
        runs = id(part) in ran
        yield from ((node.start_byte, node.end_byte, runs) for node in part.nodes)
        if runs:
            pending += part.inner


def follow_load(
    source: str, *, grammar: SourceParser = JAVASCRIPT, deadline: Deadline = NO_DEADLINE
) -> Reached:
    """What loading a file with this code does. What was found until the deadline is kept."""
    reached = Reached()
    try:
        deadline.check()
        code = _source_of(source)
        root = whole_file(code, grammar.parse(code, deadline).root_node)
        reached._files[None] = [root]
        _Machine(root, reached, deadline).run()
    except (OutOfTime, _TooMuch, RecursionError):
        reached.is_cut = True
    return reached


def _source_of(code: str) -> bytes:
    return as_node_reads(code).encode("utf-8", "replace")


class _TooMuch(Exception):
    """A file takes too many steps."""


class _Postponed(Exception):
    """One task takes too many of them while there are others that had no turn yet."""


_Values = list[Held]
_Params = ParamSpec("_Params")


def _bounded(
    method: Callable[Concatenate[_Machine, _Params], _Values],
) -> Callable[Concatenate[_Machine, _Params], _Values]:
    """Code can nest this as deep as it likes, but Python cannot."""

    @functools.wraps(method)
    def bounded(self: _Machine, *args: _Params.args, **kwargs: _Params.kwargs) -> _Values:
        if self.nested >= _MAX_NESTED:
            self.reached.is_cut = True
            return []
        self.nested += 1
        try:
            return method(self, *args, **kwargs)
        finally:
            self.nested -= 1

    return bounded


@dataclass(slots=True, eq=False)
class _LookedUp:
    """What an attribute gave so far, and the objects and names for which that was looked up."""

    cell: Cell = field(default_factory=Cell)
    known: set[tuple[Thing, str]] = field(default_factory=set)


class _Machine:
    def __init__(self, root: Part, reached: Reached, deadline: Deadline) -> None:
        self.reached = reached
        self._deadline = deadline
        self._fresh: deque[Task] = deque()
        self._again: deque[Task] = deque()
        self._task: Task | None = None
        self._last_step = _MAX_STEPS  # of the task at hand
        self._next_check = _STEPS_PER_CHECK
        self.nested = 0
        self._globals = Thing()
        self._process = Thing()  # keeps the handlers of its events
        self._for_requests = Thing()  # what the libraries for the network were given to use
        self._used: set[tuple[Thing, str]] = set()
        self._options: dict[Thing, int] = {}  # and the objects in which functions were looked for
        # What the code stores in something outside of it, and where each name was stored.
        self._added: dict[Outside, Thing] = {GLOBAL: self._globals}
        self._owners: dict[str, Cell] = {}
        self._things: dict[tuple, Thing] = {}  # by where they are made
        self._bound: dict[tuple, Bound] = {}
        self._scopes: dict[tuple, Scope] = {}
        self._clones: Counter[Part] = Counter()
        self._setters: dict[str, Cell] = {}  # by the name of the attribute
        self._getters: dict[str, Cell] = {}
        self._doubts: list[dict[tuple, Task]] = [{}, {}, {}]
        self._assumed: set[tuple] = set()
        self._texts: dict[tuple, Scope | None] = {}
        self._made: dict[tuple, set[str]] = {}  # texts, by where they were put together
        self._grown: Counter[tuple] = Counter()
        self._looked_up: dict[tuple[Get, Scope], _LookedUp] = {}
        self._called: dict[tuple, Cell] = {}
        self._root = self._run_file(root)
        self._implied = Site(_IMPLIED, self._root)

    def run(self) -> None:
        for _ in range(_MAX_ROUNDS):
            while self._fresh or self._again:
                # New code first, so that all that runs was seen once before the limits are reached.
                # None of it can use up the steps that the rest of it needs for that.
                self._last_step = _MAX_STEPS
                if self._fresh:
                    left = _MAX_STEPS - self.reached.steps
                    turns = len(self._fresh) if left < _MAX_STEPS // 2 else 1
                    self._last_step -= left - left // (2 * turns)
                task = (self._fresh or self._again).popleft()
                task.is_waiting = False
                try:
                    self._do(task)
                except _Postponed:
                    self._later(task)
                except RecursionError:  # the other steps do not depend on this one
                    self.reached.is_cut = True
            self._last_step = _MAX_STEPS
            if not self._assume():
                return
        self.reached.is_cut = True

    def count(self, steps: int = 1) -> None:
        self.reached.steps += steps
        if self.reached.steps > _MAX_STEPS:
            self.reached.steps = _MAX_STEPS + 1
            raise _TooMuch
        if self.reached.steps >= self._next_check:
            self._next_check = self.reached.steps + _STEPS_PER_CHECK
            self._deadline.check()

    def _count_values(self, values: Sized) -> None:
        """Going through many values takes as long as some steps."""
        if steps := len(values) // _VALUES_PER_STEP:
            self.count(steps)

    def _pause(self) -> None:
        """Only to be called where nothing is half done that would not be done again."""
        if self._last_step < self.reached.steps <= _MAX_STEPS:
            raise _Postponed

    def _do(self, task: Task) -> None:
        self.count()
        self._task = task
        step, scope = task.step, task.scope
        if isinstance(step, Assign):
            is_prototype = isinstance(step.to, Get) and step.to.name == "prototype"
            if is_prototype and isinstance(step.value, MakeObject):
                self._thing(step.value, scope).is_prototype = True
            held = self._value(step.value, scope)
            if isinstance(step.to, Name):
                self._add(self._cell_of(step.to, scope), held)
            else:
                names = self._names(step.to, scope)
                for thing in self._value(step.to.of, scope):
                    for name in names:
                        self._store(thing, name, held)
        elif isinstance(step, Do):
            self._look_at(step.value, scope)
        elif isinstance(step, Return):
            held = self._value(step.value, scope)
            if isinstance(step.value, This) and not held and self._doubt(_NO_RECEIVER, step, scope):
                held = [GLOBAL]  # Function("return this")()
            self._add(scope.result, held)
        elif isinstance(step, View):
            self._fill(step)
        elif isinstance(step, Options):
            self._call_options(step)
        elif isinstance(step, Use):
            self._use(step.thing, step.name)

    def _do_now(self, task: Task) -> None:
        """Do another task first, as the one at hand needs it."""
        if self.nested >= _MAX_NESTED:
            self._later(task)
            return
        before = self._task
        self.nested += 1
        try:
            self._pause()
            self._do(task)
        except _Postponed:
            self._later(task)
            raise
        finally:
            self.nested -= 1
            self._task = before

    def _look_at(self, value: Value, scope: Scope) -> None:
        """Work out something of which only matters what it does, such as ``a.b`` in a condition.

        That is nothing for an attribute, unless there is one with this name that a function gives.
        """
        while isinstance(value, Get) and isinstance(value.name, str):
            if any(self._read(self._getters.setdefault(n, Cell())) for n in (value.name, _ANY)):
                break
            value = value.of
        if not isinstance(value, Name | This | Argument):
            self._value(value, scope)

    # What is only asked when nothing else is left

    def _doubt(self, kind: int, *key: object) -> bool:
        """Whether to go on without something that did not turn up.

        A name that has no value yet can still get one. To guess before that would add what never
        happens, and nothing is ever taken back.
        """
        if (kind, *key) in self._assumed:
            return True
        self._doubts[kind][kind, *key] = self._task
        return False

    def _assume(self) -> bool:
        for kind, doubts in enumerate(self._doubts):
            if not doubts:
                continue
            # Some of them have gone since they were noted.
            self._doubts[kind] = {}
            for task in dict.fromkeys(doubts.values()):
                self._do(task)
            if still := self._doubts[kind]:
                self._doubts[kind] = {}
                self._assumed.update(still)
                for task in still.values():
                    self._later(task)
            if self._fresh or self._again:
                return True
        return False

    # Cells

    def _later(self, task: Task) -> None:
        if not task.is_waiting:
            task.is_waiting = True
            self._again.append(task)

    def _add(self, cell: Cell, held: Collection[Held]) -> bool:
        """Put values into a cell, and say whether these are its first ones."""
        is_first = False
        pending = [(cell, held)]
        while pending:
            to, values = pending.pop()
            self._count_values(values)
            new = [value for value in dict.fromkeys(values) if value not in to.held]
            if len(to.held) + len(new) > _MAX_TEXTS:
                new = self._fewer(to, new)
            if not new:
                continue
            self.count()
            is_first = is_first or (to is cell and not to.held)
            to.held.update(dict.fromkeys(new))
            for task in to.readers:
                self._later(task)
            pending += [(sink, new) for sink in to.sinks]
        return is_first

    def _fewer(self, cell: Cell, new: list[Held]) -> list[Held]:
        """Of many texts, one that is not known is enough. They are words or data."""
        if texts := [held for held in new if isinstance(held, str)]:
            room = _MAX_TEXTS - sum(isinstance(held, str) for held in cell.held)
            if len(texts) > room:
                dropped = set(texts[max(room, 0) :])
                new = [held for held in new if held not in dropped]
                if NOT_KNOWN not in cell.held and NOT_KNOWN not in new:
                    new.append(NOT_KNOWN)
        if len(cell.held) + len(new) > _MAX_HELD:
            self.reached.is_cut = True
            new = new[: _MAX_HELD - len(cell.held)]
        return new

    def _link(self, cell: Cell, sink: Cell) -> None:
        """Let ``sink`` have all that ``cell`` gets, now and later."""
        if sink is not cell and sink not in cell.sinks:
            cell.sinks[sink] = None
            self._add(sink, list(cell.held))

    def _read(self, cell: Cell) -> list[Held]:
        cell.readers[self._task] = None
        return list(cell.held)

    def _cell_of(self, name: Name, scope: Scope) -> Cell:
        if name.place is None and not name.is_global:
            name.place = name.block.find(name.text)
            name.is_global = name.place is None
        if name.place is None:
            return self._globals.cell(name.text)
        outwards, slot = name.place
        for _ in range(outwards):
            scope = scope.outer
        return scope.cell(slot)

    # Parts that run

    def _run_file(self, part: Part, outer: Scope | None = None) -> Scope:
        scope = Scope(part, outer, None, 0)
        module, exports = Thing(), Thing()
        module.cell("parent").held[Outside("module")] = None
        module.cell("exports").held[exports] = None
        module.cell("require").held[REQUIRE] = None
        module.cell("constructor").held[Outside("module")] = None
        scope.cell("module").held[module] = None
        scope.cell("exports").held[exports] = None
        scope.cell("require").held[REQUIRE] = None
        if part.file.at is None:
            scope.this.held[exports] = None
        elif outer is None:
            scope.this.held[GLOBAL] = None
        else:
            self._link(outer.this, scope.this)
        self._start(scope)
        return scope

    def _start(self, scope: Scope) -> None:
        self.reached._ran.add(id(scope.part))
        self._fresh += [Task(step, scope) for step in scope.part.read(self._deadline)]

    def _call(self, function: Function, this: Iterable[Held], given: Given, site: Site) -> Cell:
        """Run a function of the code, and give what it returns."""
        # A call is looked at again for each new value, and most of what it calls gets the same as
        # before.
        key = (function, *this, site.call, site.scope, given.content)
        if (known := self._called.get(key)) is not None:
            return known
        self.count()
        scope = self._scope_for(function, this, given, site)
        self._add(scope.this, this)
        for number, held in enumerate(given.each):
            if number >= _MAX_ARGUMENTS:
                self._add(scope.rest, held)
                continue
            if number >= len(scope.given):
                scope.given.append(Cell())
            self._add(scope.given[number], held)
        self._add(scope.rest, given.rest)
        self._called[key] = scope.result
        return scope.result

    def _scope_for(
        self, function: Function, this: Iterable[Held], given: Given, site: Site
    ) -> Scope:
        part = function.part
        key: tuple = (function,)
        depth = function.scope.depth
        if part.size <= _MAX_SHORT_CHARS and len(self._scopes) < _MAX_SCOPES:
            things = [held for held in this if isinstance(held, Thing)]
            owner = things[0] if len(things) == 1 else None
            deeper = max(depth, owner.depth + 1) if owner is not None else depth
            # With the same texts it does the same, wherever it is called. Bundles load their
            # modules like that.
            texts = [self._only_text(held) for held in given.each]
            if given.rest or None in texts:
                deeper = max(deeper, site.scope.depth + 1)
                texts = [site.call, site.scope]
            if deeper <= 1 or (deeper <= _MAX_DEPTH and self._clones[part] < _MAX_SCOPES_OF_ONE):
                key = (function, owner, *texts)
                depth = deeper
        if (scope := self._scopes.get(key)) is None:
            scope = self._scopes[key] = Scope(part, function.scope, function, depth)
            self._clones[part] += depth > 1
            self._start(scope)
        return scope

    def _only_text(self, held: Iterable[Held]) -> str | None:
        held = list(held)
        if len(held) == 1 and isinstance(held[0], OneOfMany):
            held = self._all_of(held[0].thing)
        return held[0] if len(held) == 1 and isinstance(held[0], str) else None

    # Values

    def _value(self, value: Value | None, scope: Scope) -> list[Held]:
        if value is None:
            return []
        if isinstance(value, str):
            return [value]
        return _VALUES[type(value)](self, value, scope)

    def _value_of_unknown(self, _value: Unknown, _scope: Scope) -> list[Held]:
        return [NOT_KNOWN]

    def _value_of_name(self, name: Name, scope: Scope) -> list[Held]:
        held = self._read(self._cell_of(name, scope))
        if name.is_global and name.text not in _NOTHING:
            held = [one for each in held for one in self._settled(each, GLOBAL)]
            held.append(GLOBAL if name.text in _GLOBAL_OBJECTS else Outside("", (name.text,)))
        return held

    def _names(self, get: Get, scope: Scope) -> list[str | None]:
        """The names that an attribute can have, with None for one that does not show."""
        if isinstance(get.name, str):
            return [get.name]
        held = self._open(self._value(get.name, scope))
        if not held and self._doubt(_NO_NAME, get, scope):
            return [None]
        return list(dict.fromkeys(map(_as_name, held)))

    def _value_of_get(self, get: Get, scope: Scope) -> list[Held]:
        if isinstance(get.of, Super):
            return [held for _, held in self._of_super(get, scope)]
        owners = self._open(self._value(get.of, scope))
        result = self._looked_up.setdefault((get, scope), _LookedUp())
        found: list[Held] = []
        for name in self._names(get, scope):
            for of in owners:
                if name is None or not isinstance(of, Thing):
                    found += self._get(of, name)
                elif (of, name) not in result.known:
                    view = self._view(of, name)
                    result.known.add((of, name))
                    self._link(view, result.cell)
                    self._add(result.cell, self._built_in(of, name))
        return list(dict.fromkeys([*self._read(result.cell), *found]))

    def _of_super(self, get: Get, scope: Scope) -> Iterator[tuple[Held, Held]]:
        for base in self._bases_of_home(get.of, scope):
            for name in self._names(get, scope):
                for held in self._get(base, name):
                    yield base, held

    def _bases_of_home(self, value: Super, scope: Scope) -> list[Held]:
        for _ in range(value.outwards):
            scope = scope.outer
        home = scope.function.home if scope.function is not None else None
        return self._read(home.bases) if home is not None else []

    def _value_of_load(self, load: Load, scope: Scope) -> list[Held]:
        module = self._load(load.module, scope, load.at)
        return [module] if load.name is None else self._get(module, load.name)

    def _load(self, name: str, scope: Scope, at: int) -> Held:
        if is_data_url(name):  # a module that is written out in its address
            if code := data_url_code(name):
                self._run_text(code, scope, at)
            return NOT_KNOWN
        name = name.removeprefix("node:")
        return Outside("", ("process",)) if name == "process" else Outside(name)

    def _value_of_make(self, make: Make, scope: Scope) -> list[Held]:
        return [self._function(make.part, scope)]

    def _function(self, part: Part, scope: Scope, home: Thing | None = None) -> Function:
        if (found := self._things.get((part, scope))) is None:
            found = self._things[part, scope] = Function(part, scope, home=home)
            found.cell("prototype").held[prototype := Thing(scope.depth)] = None
            prototype.is_prototype = True
        return found

    def _value_of_object(self, make: MakeObject, scope: Scope) -> list[Held]:
        thing = self._thing(make, scope, is_list=make.is_list)
        for key, value, how in make.fields:
            if how and isinstance(value, Make):  # a method, which knows its object as "super"
                held: list[Held] = [self._function(value.part, scope, home=thing)]
            else:
                held = self._value(value, scope)
            if key == "__proto__":
                self._add(thing.bases, held)
                continue
            is_known = make.is_list or isinstance(key, str)
            for name in [key] if is_known else self._keys(make, key, scope):
                self._define(thing, name, held, how)
        for other in make.others:
            for held in self._value(other, scope):
                self._add(thing.others, self._opened(held))
        for other in make.later:
            self._put(thing, None, self._in_lists(self._value(other, scope)))
        return [thing]

    def _will_use(self, thing: Thing, name: str) -> None:
        """Call what JavaScript calls by itself, whatever is done with the object."""
        if (thing, name) not in self._used:
            self._used.add((thing, name))
            self._fresh.append(Task(Use(thing, name), self._root))

    def _use(self, thing: Thing, name: str) -> None:
        functions = self._read(self._view(thing, name))
        results = self._invoke_all(functions, Given([]), self._implied, [thing])
        if name in _ITERATORS:
            self._put(thing, _EACH, self._gone_through(results))

    def _gone_through(self, iterators: Iterable[Held]) -> list[Held]:
        """What "for (const x of ...)" gets from these."""
        found: list[Held] = []
        for iterator in iterators:
            if _is_list(iterator):
                found += self._one_of(iterator)
                continue
            functions = self._get(iterator, "next") if isinstance(iterator, Thing) else []
            for step in self._invoke_all(functions, Given([]), self._implied, [iterator]):
                found += self._get(step, "value")
        return found

    def _keys(self, make: object, key: Value | None, scope: Scope) -> list[str | None]:
        held = self._value(key, scope)
        if not held and not self._doubt(_NO_NAME, make, key, scope):
            return []
        return [_as_name(name) for name in held] or [None]

    def _define(self, thing: Thing, name: str | None, held: list[Held], how: str) -> None:
        if how == "set":
            if name is not None:
                self._add(
                    self._setters.setdefault(name, Cell()),
                    [Bound(function, Cell([thing]), [], Cell()) for function in held]
                    if (thing, name) not in self._things
                    else [],
                )
                self._things[thing, name] = thing
            return
        if how == "get":
            if name is not None:
                self._add(self._getters.setdefault(name, Cell()), held)
            held = [Accessor(function) for function in held]
        self._put(thing, name, held)

    def _thing(self, *where: object, is_list: bool = False) -> Thing:
        """The object that is made at this place in this scope, which is the last of ``where``."""
        if (thing := self._things.get(where)) is None:
            thing = self._things[where] = Thing(where[-1].depth, is_list=is_list)
        return thing

    def _value_of_class(self, make: MakeClass, scope: Scope) -> list[Held]:
        made = self._things.get((make, scope))
        if made is None:
            made = Function(make.constructor, scope, is_class=True, fields=make.fields)
            self._things[make, scope] = made
            prototype = Thing(scope.depth)
            prototype.is_prototype = True
            made.home = prototype
            made.cell("prototype").held[prototype] = None
            prototype.cell("constructor").held[made] = None
        prototype = made.home
        for base in self._value(make.base, scope):
            self._add(made.bases, [base])
            self._add(prototype.bases, self._prototypes(base))
        for key, part, how, is_static in make.methods:
            home = made if is_static else prototype
            method = self._function(part, scope, home)
            for name in [key] if isinstance(key, str) else self._keys(make, key, scope):
                self._define(home, name, [method], how)
        return [made]

    def _prototypes(self, function: Held) -> list[Held]:
        if isinstance(function, Outside):
            return [function.result]
        return self._get(function, "prototype")

    def _value_of_choice(self, choice: OneOf, scope: Scope) -> list[Held]:
        return [held for value in choice.values for held in self._value(value, scope)]

    def _value_of_sum(self, value: Sum, scope: Scope) -> list[Held]:
        texts = [""]
        is_known = True
        for number, part in enumerate(value.parts):
            held = self._open(self._value(part, scope))
            if not held and not self._doubt(_NO_NAME, value, number, scope):
                texts = []
            more = [one for one in held if isinstance(one, str)]
            is_known = is_known and len(more) == len(held) > 0
            if len(texts) * len(more) > _MAX_COMBINED:
                is_known, more = False, []
            texts = [a + b for a in texts for b in more if len(a) + len(b) <= MAX_CHARS]
        made = self._put_together(texts, value, scope)
        return made if is_known else [*made, NOT_KNOWN]

    def _put_together(self, texts: list[str], where: Sum | Call, scope: Scope) -> list[Held]:
        """The same texts. Where each is made from the last one, this would never come to an end."""
        made = self._made.setdefault((where, scope), set())
        if new := [text for text in texts if text not in made]:
            self._grown[where, scope] += 1
            if self._grown[where, scope] > _MAX_GROWN:
                return [NOT_KNOWN]
            made.update(new)
            if len(self.reached.made) > _MAX_MADE:
                raise _TooMuch
            at = where.at if scope.part.file.at is None else scope.part.file.at
            for text in new:
                self.reached.made.setdefault(text, at)
        return list(texts)

    def _made_by(self, text: str | None, site: Site) -> list[Held]:
        """What a function of JavaScript made of a text, if that is known."""
        return [NOT_KNOWN] if text is None else self._put_together([text], site.call, site.scope)

    def _value_of_each(self, each: Each, scope: Scope) -> list[Held]:
        return [one for held in self._value(each.of, scope) for one in self._one_of(held)]

    def _one_of(self, held: Held) -> list[Held]:
        """Something that is in a list or an object."""
        if isinstance(held, Thing) and held.is_map:
            return [self._pair_of(held)]
        if isinstance(held, Thing):
            given = [] if held.is_list else self._read(self._view(held, _EACH))
            return [OneOfMany(held), *given]
        if isinstance(held, OneOfMany):
            return [one for inner in self._all_of(held.thing) for one in self._one_of(inner)]
        return self._get(held, None)

    def _value_of_argument(self, argument: Argument, scope: Scope) -> list[Held]:
        if not argument.is_rest:
            while len(scope.given) <= argument.number:
                scope.given.append(Cell())
            return [*self._read(scope.given[argument.number]), *self._read(scope.rest)]
        thing = self._thing(argument, scope, is_list=True)
        while len(scope.given) < _MAX_ARGUMENTS // 5:
            scope.given.append(Cell())
        for number, cell in enumerate(scope.given[argument.number :]):
            if held := self._read(cell):
                self._put(thing, str(number), held)
        self._put(thing, None, self._read(scope.rest))
        return [thing]

    def _value_of_this(self, this: This, scope: Scope) -> list[Held]:
        for _ in range(this.outwards):
            scope = scope.outer
        return self._read(scope.this)

    def _value_of_super(self, value: Super, scope: Scope) -> list[Held]:
        return self._bases_of_home(value, scope)

    def _value_of_itself(self, _value: Itself, scope: Scope) -> list[Held]:
        return [scope.function] if scope.function is not None else []

    # Attributes

    def _get(self, of: Held, name: str | None) -> list[Held]:
        """What ``of`` has under a name. None is for a name that does not show."""
        if isinstance(of, OneOfMany):
            found = [held for one in self._all_of(of.thing) for held in self._get(one, name)]
        elif isinstance(of, Thing):
            if name is None:
                return [OneOfMany(of)]
            found = [*self._read(self._view(of, name)), *self._built_in(of, name)]
        elif isinstance(of, Outside):
            found = [*self._get_added(of, name), *self._get_outside(of, name)]
        elif found := self._get_added(of, name):
            pass
        elif name in _WAYS_TO_CALL:
            found = [Method(name, of)] if _can_wrap(of) else []
        elif isinstance(of, str) and name in METHODS:
            found = [Method(name)]
        elif name == "__proto__":
            found = [_EVERYTHING]
        elif name == "constructor":
            found = [Outside("", ("String" if isinstance(of, str) else "Function",))]
        else:
            found = []
        return list(dict.fromkeys(found))

    def _built_in(self, thing: Thing, name: str) -> list[Held]:
        """What every object, list or function has."""
        if name == "constructor":
            return [Outside("", ("Function" if isinstance(thing, Function) else "Object",))]
        if name == "__proto__":
            return self._read(thing.bases) or [_EVERYTHING]
        if isinstance(thing, Function):
            return [Method(name, thing)] if name in _WAYS_TO_CALL else []
        return [Method(name)] if thing.is_list and name in _LIST_METHODS else []

    # What is found in an object is kept in a cell, which grows together with the object and with
    # those that it has something from. Many objects are copies of copies of others.

    def _view(self, thing: Thing, name: str | None) -> Cell:
        if (cell := thing.views.get(name)) is None:
            cell = thing.views[name] = Cell()
            self._do_now(Task(View(thing, name, cell), self._root))
        return cell

    def _all_of(self, thing: Thing) -> list[Held]:
        """All that is in a list or an object."""
        return self._read(self._view(thing, None))

    def _fill(self, view: View) -> None:
        thing, name, cell = view.thing, view.name, view.cell
        if name is None:
            self._fill_with_all(thing, cell)
            return
        found = self._read(thing.cell(name))
        if name == _CALLED:  # the names of all of them, and not only the nearest
            self._add(cell, found)
            for other in (*self._read(thing.others), *self._read(thing.bases)):
                if isinstance(other, Thing):
                    self._link(self._view(other, name), cell)
            return
        if not thing.is_list and name.isdecimal():  # const [a] = {[Symbol.iterator]: ...}
            found += self._read(thing.cell(_EACH))
        if not thing.is_list or name.isdecimal():
            for held in self._read(thing.some):
                found += self._under_name(thing, held, name)
        for held in found:
            self._add(cell, self._settled(held, thing))
        others = self._read(thing.others)
        for other in others:
            self._take(other, name, cell)
        if not found and not any(
            other.views[name].held for other in others if isinstance(other, Thing)
        ):
            for base in self._read(thing.bases):
                self._take(base, name, cell)

        for owner in self._owners_of(name):
            if owner == _EVERYTHING and thing is not self._added[owner]:
                self._link(self._view(self._added[owner], name), cell)

    def _take(self, of: Held, name: str | None, cell: Cell) -> None:
        if isinstance(of, Thing):
            self._link(self._view(of, name), cell)
        else:
            self._add(cell, self._get(of, name))

    def _fill_with_all(self, thing: Thing, cell: Cell) -> None:
        self._read(thing.grown)
        left_out = [thing.fields.get(_CALLED)]
        if isinstance(thing, Function):
            left_out.append(thing.fields["prototype"])
        for each in [*thing.fields.values(), thing.some]:
            if each in left_out or not each.held:
                continue
            for held in self._read(each):
                for value in self._settled(held, thing):
                    if isinstance(value, OneOfMany):
                        self._link(self._view(value.thing, None), cell)
                    else:
                        self._add(cell, [value])
        for other in self._read(thing.others):
            self._take(other, None, cell)

    def _under_name(self, thing: Thing, held: Held, name: str) -> list[Held]:
        """What was stored under a name that did not show, if ``name`` was that name."""
        if isinstance(held, Outside):
            return [held.named(name)]
        gives = isinstance(held, Accessor)
        inner = held.function if gives else held
        if isinstance(inner, OneOfMany):
            # Objects are copied name by name, but what moves to another list changes its place.
            found = [] if thing.is_list else self._read(self._view(inner.thing, name))
            if thing.is_list or (not found and self._doubt(_NOT_THERE, thing, inner.thing, name)):
                found = self._all_of(inner.thing)
            return [Accessor(one) for one in found] if gives else found
        if not gives:
            return [held]
        return [  # "get: () => from[key]"
            one
            for given in self._settled(held, thing)
            for one in (
                self._under_name(thing, given, name)
                if isinstance(given, OneOfMany | Outside)
                else [given]
            )
        ]

    def _settled(self, held: Held, this: Held) -> list[Held]:
        """The value of an attribute that a function gives."""
        if not isinstance(held, Accessor):
            return [held]
        return self._invoke(held.function, [this], Given([]), self._implied)

    def _owners_of(self, name: str) -> list[Held]:
        """The things outside of the code in which it stored something under this name."""
        owners = self._owners
        return [
            *self._read(owners.setdefault(name, Cell())),
            *self._read(owners.setdefault(_ANY, Cell())),
        ]

    def _get_added(self, of: Held, name: str | None) -> list[Held]:
        """What the code itself stored there, as in ``console.log = f``."""
        if name is None or (of == NOT_KNOWN and name in CALLBACKS):
            return []
        return [
            held
            for owner in dict.fromkeys(self._owners_of(name))
            if owner in (of, _EVERYTHING)
            for held in self._read(self._view(self._added[owner], name))
        ]

    def _inside(self, of: Held, name: str | None) -> Thing | None:
        """Where something is kept that the code stores in ``of`` under this name."""
        if not isinstance(of, Outside):
            return of if isinstance(of, Thing) else None
        if not of.module and len(of.names) == 2 and of.last in ("prototype", "__proto__"):
            of = _EVERYTHING
        if (thing := self._added.get(of)) is None:
            thing = Thing()
            if is_kept_for_requests(of.module, of.names):
                self._keep_for_requests([thing])
            self._added[of] = thing
        if of != GLOBAL:
            self._add(self._owners.setdefault(_ANY if name is None else name, Cell()), [of])
        return thing

    def _use_there(self, of: Held, names: Iterable[str | None]) -> None:
        """Call what the code put there under these names, if Node does that by itself."""
        for name in names if isinstance(of, Outside) else ():
            if name is not None and is_called_there(of.module, of.names, name):
                functions = self._get_added(of, name)
                self._invoke_all(functions, Given([], [NOT_KNOWN]), self._implied, [of])

    def _get_outside(self, of: Outside, name: str | None) -> list[Held]:
        if of == NOT_KNOWN:
            return [] if name in CALLBACKS else [of]
        if of == GLOBAL:
            if name is None:
                return [of.get(SOME)]
            if name in _GLOBAL_OBJECTS:
                return [of]
            return [*self._read(self._view(self._globals, name)), of.get(name)]
        if name in _WAYS_TO_CALL and of != _REFLECT:
            return [Method(name, of)]
        if name == "default" and not of.names:
            return [of]
        if of.module == "buffer" and name is not None:
            return [Outside("", (name,))]
        if name == "constructor" and of == _PROTOTYPE:
            return [_MAKES_FUNCTIONS]
        if name == "constructor" and not of.module and of.last[:1].isupper():
            return [Outside("", ("Function",))]
        return [of.get(name or SOME)]

    def _opened(self, held: Held) -> list[Held]:
        return self._all_of(held.thing) if isinstance(held, OneOfMany) else [held]

    def _open(self, held: Collection[Held]) -> list[Held]:
        """The same, for many at once."""
        opened: dict[Held, None] = {}
        for one in held:
            if isinstance(one, OneOfMany):
                opened.update(dict.fromkeys(self._all_of(one.thing)))
            else:
                opened[one] = None
        self._count_values(opened)
        return list(opened)

    def _put(self, thing: Thing, name: str | None, held: Collection[Held]) -> None:
        self._pause()
        if self._add(thing.some if name is None else thing.cell(name), held):
            for task in thing.grown.readers:
                self._later(task)
        if name in CALLED_BY_ITSELF:
            self._add(thing.cell(_CALLED), [name])
            if not thing.is_prototype:
                self._will_use(thing, name)

    def _in_lists(self, lists: Iterable[Held]) -> list[Held]:
        return [one for held in lists for one in self._one_of(held)]

    def _store(self, of: Held, name: str | None, held: list[Held]) -> None:
        """``of.name = held``"""
        if isinstance(of, Outside) and is_called_there(of.module, of.names, name or ""):
            self._invoke_all(held, Given([], [NOT_KNOWN]), self._implied, [of])
        if isinstance(of, OneOfMany):
            for one in self._all_of(of.thing):
                if not isinstance(one, OneOfMany):
                    self._store(one, name, held)
        if (of := self._inside(of, name)) is None:
            return
        if name == "__proto__":
            self._add(of.bases, held)
            return
        for one in held if name == "prototype" else ():
            if isinstance(one, Thing):
                one.is_prototype = True
        self._put(of, name, held)
        if name is not None:
            setters = self._setters
            for setter in [
                *self._read(setters.setdefault(name, Cell())),
                *self._read(setters.setdefault(_ANY, Cell())),
            ]:
                owner = next(iter(setter.this.held))
                if owner is of or owner in self._chain(of):
                    site = self._implied
                    self._invoke(setter.function, [of], Given([held]), site)

    def _chain(self, thing: Thing) -> set[Thing]:
        """The prototypes of an object."""
        found: set[Thing] = set()
        pending = [thing]
        while pending:
            for base in self._read(pending.pop().bases):
                if isinstance(base, Thing) and base not in found:
                    found.add(base)
                    pending.append(base)
        return found

    # Calls

    def _value_of_call(self, call: Call, scope: Scope) -> list[Held]:
        site = Site(call, scope, call.is_new)
        given = self._arguments(call, scope)
        found: list[Held] = []
        function = call.function
        if isinstance(function, Super):
            this = self._this_of(function, scope)
            for base in self._bases_of_class(function, scope):
                self._construct(base, this, given, site)
            return this
        for held, this in self._functions(function, scope, given, site, found):
            found += self._invoke(held, this, given, site)
        if _runs_steps(function):
            for held in given.at(0):
                found += self._invoke(held, [], Given([]), site)
        return list(dict.fromkeys(found))

    def _functions(
        self, function: Value | None, scope: Scope, given: Given, site: Site, found: list[Held]
    ) -> Iterator[tuple[Held, list[Held]]]:
        """What is called, each with what it is called on."""
        if not isinstance(function, Get):
            for held in self._value(function, scope):
                yield held, []
            return
        if isinstance(function.of, Super):
            this = self._this_of(function.of, scope)
            for _, held in self._of_super(function, scope):
                yield held, this
            return
        receivers = self._open(self._value(function.of, scope))
        names = self._names(function, scope)
        for of in receivers:
            for name in names:
                functions = self._get(of, name)
                for held in functions:
                    yield held, [of]
                if name is not None and not functions:
                    found += self._without_method(of, name, given, site)
        called = [name for name in names if name in CALLBACKS]
        if called and not receivers and self._doubt(_NO_RECEIVER, function, scope):
            for held in given.each[:2]:
                found += self._invoke_all(held, Given([]), site)

    def _this_of(self, value: Super, scope: Scope) -> list[Held]:
        for _ in range(value.outwards):
            scope = scope.outer
        return self._read(scope.this)

    def _bases_of_class(self, value: Super, scope: Scope) -> list[Held]:
        for _ in range(value.outwards):
            scope = scope.outer
        return self._read(scope.function.bases) if scope.function is not None else []

    def _arguments(self, call: Call, scope: Scope) -> Given:
        given = Given([])
        for number, argument in enumerate(call.arguments):
            if call.spread is None or number < call.spread:
                given.each.append(self._value(argument, scope))
            elif number == call.spread == len(call.arguments) - 1 and isinstance(argument, Each):
                self._spread(self._value(argument.of, scope), given)
            else:
                given.rest = [*given.rest, *self._value(argument, scope)]
        return given

    def _spread(self, lists: Iterable[Held], given: Given) -> None:
        """Add what is in a list, each at its place: ``f(...list)`` and ``f.apply(x, list)``."""
        before = len(given.each)
        for held in lists:
            if not isinstance(held, Thing):
                given.rest = [*given.rest, *self._one_of(held)]
                continue
            self._read(held.grown)
            for name, cell in list(held.fields.items()):
                if (place := _place(name)) is not None and place < _MAX_ARGUMENTS:
                    while len(given.each) <= before + place:
                        given.each.append([])
                    given.each[before + place] = [*given.each[before + place], *self._read(cell)]
            others = [
                OneOfMany(other) for other in self._read(held.others) if isinstance(other, Thing)
            ]
            by_iterator = [] if held.is_list else self._read(self._view(held, _EACH))
            given.rest = [*given.rest, *self._read(held.some), *others, *by_iterator]

    def _invoke_all(
        self, functions: Iterable[Held], given: Given, site: Site, this: Iterable[Held] = ()
    ) -> list[Held]:
        return [
            held
            for function in functions
            if _is_callable(function)
            for held in self._invoke(function, list(this), given, site)
        ]

    @_bounded
    def _invoke(self, function: Held, this: list[Held], given: Given, site: Site) -> list[Held]:
        """Call ``function``, and give what comes out."""
        if isinstance(function, OneOfMany):
            return [
                held
                for one in self._all_of(function.thing)
                for held in self._invoke(one, this or [function.thing], given, site)
            ]
        if site.is_new and isinstance(function, Function):
            return self._new(function, given, site)
        if isinstance(function, Function):
            return [] if function.is_class else self._read(self._call(function, this, given, site))
        if isinstance(function, Outside):
            return self._call_outside(function, this, given, site)
        if isinstance(function, Bound):
            each = [self._read(cell) for cell in function.given]
            both = Given([*each, *given.each], [*self._read(function.rest), *given.rest])
            return self._invoke(function.function, self._read(function.this), both, site)
        if isinstance(function, Taker):
            if function.cell is not None:
                self._add(function.cell, given.at(0))
        elif isinstance(function, Method):
            return self._call_method(function, this, given, site)
        return []

    def _new(self, function: Function, given: Given, site: Site) -> list[Held]:
        thing = self._thing("new", function, site.call, site.scope)
        self._add(thing.bases, self._get(function, "prototype"))
        result = self._construct(function, [thing], given, site)
        for name in self._read(self._view(thing, _CALLED)):
            self._will_use(thing, name)
        return [thing, *result]

    @_bounded
    def _construct(self, function: Held, this: list[Held], given: Given, site: Site) -> list[Held]:
        """Let a class make ``this``. Gives what its constructor returns, if that is an object."""
        if isinstance(function, OneOfMany):
            return [
                held
                for one in self._all_of(function.thing)
                for held in self._construct(one, this, given, site)
            ]
        if not isinstance(function, Function):
            return self._invoke(function, this, given, Site(site.call, site.scope, True))
        if function.field_part is not None:
            fields = self._function(function.field_part, function.scope, function.home)
            self._call(fields, this, Given([]), site)
        if function.part is not None:
            result = self._read(self._call(function, this, given, site))
            return [held for held in result if not isinstance(held, str)]
        return [
            held
            for base in self._read(function.bases)
            for held in self._construct(base, this, given, site)
        ]

    def _bind(self, function: Held, given: Given, site: Site) -> Bound:
        key = (function, site.call, site.scope)
        if (bound := self._bound.get(key)) is None:
            bound = self._bound[key] = Bound(function, Cell(), [], Cell())
        self._add(bound.this, given.at(0))
        rest = given.after(1)
        for number, held in enumerate(rest.each):
            if number >= len(bound.given):
                bound.given.append(Cell())
            self._add(bound.given[number], held)
        self._add(bound.rest, rest.rest)
        return bound

    def _call_method(
        self, method: Method, this: list[Held], given: Given, site: Site
    ) -> list[Held]:
        name = method.name
        if method.of is None:
            return [
                held
                for of in this
                for one in self._opened(of)
                if isinstance(one, Thing | str)
                for held in (
                    self._call_on_text(one, name, given, site)
                    if isinstance(one, str)
                    else self._call_on_list(one, name, given, site)
                )
            ]
        if method.of == _PROTOTYPE:  # Function.prototype.call.call(f)
            return [
                held
                for of in this
                if _is_callable(of) and _can_wrap(of)
                for held in self._call_method(Method(name, of), [], given, site)
            ]
        if name == "bind":
            return [self._bind(method.of, given, site) if _can_wrap(method.of) else method.of]
        if name == "call":
            return self._invoke(method.of, given.at(0), given.after(1), site)
        listed = Given([])
        self._spread(given.at(1), listed)
        return self._invoke(method.of, given.at(0), listed, site)

    def _call_on_text(self, text: str, name: str, given: Given, site: Site) -> list[Held]:
        if name not in METHODS:
            return []
        if name in LIST_CALLBACKS:
            self._invoke_all(given.all(), Given([[text]]), site)
        arguments = self._texts_in(given, site)
        made = after_call(text, name, arguments) if arguments is not None else []
        if isinstance(made, str):
            return self._made_by(made, site)
        if made is None:
            return [self._list_of([NOT_KNOWN], name, site) if name == "split" else NOT_KNOWN]
        return [self._in_order([[piece] for piece in made], name, site)] if made else []

    def _texts_in(self, given: Given, site: Site) -> list[str | None] | None:
        """The arguments as texts, each if it is known, or None if some have no value yet."""
        if not all(given.each) and not self._doubt(_NO_NAME, site.call, site.scope):
            return None
        return [*map(self._only_text, given.each), *([None] if given.rest else [])]

    def _in_order(self, parts: list[Iterable[Held]], name: str, site: Site) -> Thing:
        thing = self._thing(name, site.call, site.scope, is_list=True)
        for number, held in enumerate(parts[:_MAX_PIECES]):
            self._put(thing, str(number), held)
        self._put(thing, None, [held for part in parts[_MAX_PIECES:] for held in part][:1])
        return thing

    def _ordered(self, thing: Thing) -> list[list[Held]] | None:
        """What a list has at each of its places, if that is known for all of them."""
        self._read(thing.grown)
        moved = OneOfMany(thing)  # the order is that before
        if any(held != moved for held in self._read(thing.some)):
            return None
        if self._read(thing.others) or thing.is_map:
            return None
        count = sum(name.isdecimal() and bool(cell.held) for name, cell in thing.fields.items())
        places = [thing.fields.get(str(number)) for number in range(count)]
        return None if None in places else [self._read(cell) for cell in places]

    def _call_on_list(self, thing: Thing, name: str, given: Given, site: Site) -> list[Held]:
        if name in _MOVES_IN_LIST:
            self._put(thing, None, [OneOfMany(thing)])
        if name == "splice":
            self._put(thing, None, given.after(_PUTS_BEHIND[name]).all())
        if name in _ADDS_TO_LIST:
            self._put(thing, None, given.all())
            return [thing]
        if name == "next":
            self._put(thing, SENT, given.at(0))
            step = self._thing(name, site.call, site.scope)
            self._put(step, "value", self._one_of(thing))
            return [step]
        if name == "set":
            for key in given.at(0) or [NOT_KNOWN]:
                self._put(thing, key if isinstance(key, str) else None, given.at(1))
            return [thing]
        if name == "get":
            keys = [key for key in given.at(0) if isinstance(key, str)]
            if not keys:
                return [OneOfMany(thing)]
            named = [held for key in keys for held in self._read(thing.cell(key))]
            return [*named, *self._read(thing.some)]
        if name == "concat":
            both = self._list_of(self._flat(given.all()), name, site)
            self._add(both.others, [thing])
            return [both]
        if name == "keys":
            return [self._list_of([NOT_KNOWN], name, site)]
        if name == "entries":
            return [self._pairs_of(thing, site)]
        if name == "values" and thing.is_map:
            return [self._list_of([OneOfMany(thing)], name, site)]
        if name == "join":
            between = self._texts_in(given, site)
            texts = [self._only_text(held) for held in self._ordered(thing) or [[]]]
            if between is None or None in (*between[:1], *texts):
                return [NOT_KNOWN]
            return self._made_by((between[0] if between else ",").join(texts), site)
        if name in ("reverse", "toReversed") and (parts := self._ordered(thing)):
            return [thing, self._in_order(parts[::-1], name, site)]
        results = self._call_for_each(thing, name, given, site) if name in LIST_CALLBACKS else []
        if name in ("map", "flatMap"):
            results = results if name == "map" else self._flat(results)
            return [self._list_of(results, name, site)]
        if name in ("reduce", "reduceRight"):
            return [*results, *given.at(1), OneOfMany(thing)]
        if name in _ONE_OF_LIST:
            return [OneOfMany(thing)]
        if name in _PARTS_OF_LIST:
            return [self._selected(thing, name, given, site)]
        if name == "fill":
            self._put(thing, None, given.at(0))
        return [thing] if name in _SAME_LIST else []

    def _selected(self, thing: Thing, name: str, given: Given, site: Site) -> Thing:
        """A new list with what is in another one."""
        if name == "slice" and (parts := self._ordered(thing)) is not None:
            limits = [_place(text or "") for text in self._texts_in(given, site) or ()]
            if None not in limits and len(limits) == len(given.each):
                start, end = (*limits, *(0, None)[len(limits) :])[:2]
                return self._in_order(parts[start:end], name, site)
        held: list[Held] = [OneOfMany(thing)]
        if name == "flat":
            held = self._flat(held)
        elif name in _PUTS_BEHIND:
            held += given.after(_PUTS_BEHIND[name]).all()
        return self._list_of(held, name, site)

    def _flat(self, held: Collection[Held]) -> list[Held]:
        """Instead of a list, what is in it."""
        return [OneOfMany(one) if _is_list(one) else one for one in self._open(held)]

    def _call_for_each(self, thing: Thing, name: str, given: Given, site: Site) -> list[Held]:
        one = [OneOfMany(thing)]
        if name in ("sort", "toSorted"):
            return self._invoke_all(given.at(0), Given([one, one]), site)
        if name not in ("reduce", "reduceRight"):
            return self._invoke_all(given.at(0), Given([one, [NOT_KNOWN], [thing]]), site)
        # What one call gives is the first argument of the next.
        so_far = self._thing("so far", site.call, site.scope).some
        self._add(so_far, given.at(1) or one)
        results = self._invoke_all(given.at(0), Given([self._read(so_far), one, [NOT_KNOWN]]), site)
        self._add(so_far, results)
        return results

    def _list_of(self, held: Collection[Held], *where: object) -> Thing:
        site = where[-1]
        thing = self._thing(*where[:-1], site.call, site.scope, is_list=True)
        self._put(thing, None, held)
        return thing

    def _pairs_of(self, thing: Held, site: Site) -> Thing:
        return self._list_of([self._pair_of(thing)], "pairs", thing, site)

    def _pair_of(self, of: Held) -> Thing:
        """A name of an object or a Map, with the value."""
        pair = self._thing("pair", of, of if isinstance(of, Thing) else self._root, is_list=True)
        self._put(pair, "0", [NOT_KNOWN])
        self._put(pair, "1", [OneOfMany(of)] if isinstance(of, Thing) else self._one_of(of))
        return pair

    def _without_method(self, of: Held, name: str, given: Given, site: Site) -> list[Held]:
        """A call of something that ``of`` does not have: it is a promise, a text or an emitter."""
        if name in PROMISE_CALLBACKS:
            # "await x" is taken for x, so a promise of something is that as well.
            handed = Given([] if name == "finally" else [[NOT_KNOWN] if name == "catch" else [of]])
            results = self._invoke_all(given.at(0), handed, site)
            if name == "then":
                results += self._invoke_all(given.at(1), Given([[NOT_KNOWN]]), site)
            return results if name == "then" and given.at(0) else [of, *results]
        if name in LIST_CALLBACKS and isinstance(of, str | Outside):
            return self._invoke_all(given.all(), Given([[of]]), site)
        return []

    # Calls of what is not in the code

    def _call_outside(
        self, function: Outside, this: list[Held], given: Given, site: Site
    ) -> list[Held]:
        if function == NOT_KNOWN:
            return [function]
        module, names = function.module, function.names
        last = function.last
        if last in PROMISE_CALLBACKS and this:
            return self._without_method(this[0], last, given, site)
        if connects(module, names, is_new=site.is_new):
            self._note(self.reached.connects, function, site)
            self._use_options(given.all())
            self._use_options([self._for_requests], _MAX_OPTIONS_DEPTH + 1)
        elif is_kept_for_requests(module, names):
            self._keep_for_requests(given.all())
        if starts_program(module, names):
            self._note(self.reached.starts, function, site)
            self._use_options(given.all())
        elif uses_options(module, names):
            self._use_options(given.all())
        if (found := self._call_special(function, this, given, site)) is not None:
            return found
        functions = [held for held in self._open(given.all()) if _is_callable(held)]
        found = [function.result]
        site = Site(site.call, site.scope)  # what it calls itself is not called with "new"
        if last in LISTENING:
            self._listen(function, this or found, given, site)
            return this or found
        if calls_given(module, names):
            handed = Given([], [function.result])
            for held in functions:
                # What is not in the code either is not given anything that it could call in turn.
                one = Given([]) if isinstance(held, Outside) else handed
                found += self._invoke_all([held], one, site, [function.result])
        else:
            # A library can give back what does the same as the function that it was given.
            found += [held for held in functions if not isinstance(held, Outside)]
        return found

    def _keep_for_requests(self, held: Iterable[Held]) -> None:
        """Interceptors, agents and defaults are not used before something connects."""
        kept = [one for one in held if not isinstance(one, str | Outside)]
        self._put(self._for_requests, None, kept)

    def _use_options(self, given: Collection[Held], depth: int = _MAX_OPTIONS_DEPTH) -> None:
        """Call the functions in options, such as ``{hooks: {beforeRequest: [() => ...]}}``.

        That is done once for each object, as many requests can have the same one.
        """
        for options in self._open(given):
            if isinstance(options, Function) or not isinstance(options, Thing):
                continue
            if self._options.get(options, 0) < depth:
                self._options[options] = depth
                self._fresh.append(Task(Options(options, depth), self._root))

    def _call_options(self, options: Options) -> None:
        inside = [
            held for held in self._all_of(options.thing) if not isinstance(held, str | Outside)
        ]
        self._invoke_all(inside, Given([], [NOT_KNOWN]), self._implied, [options.thing])
        self._use_options(inside, options.depth - 1)

    def _note(self, where: dict[int, str], function: Outside, site: Site) -> None:
        at = site.scope.part.file.at
        names = (name for name in function.names if name not in (CALLED, SOME))
        name = ".".join(filter(None, (function.module, *names)))
        where.setdefault(site.call.at if at is None else at, name)

    def _listen(self, function: Outside, this: list[Held], given: Given, site: Site) -> None:
        events = [held for held in given.at(0) if isinstance(held, str)]
        if function.names[:1] == ("process",) and len(function.names) == 2:
            self._use_emitter(function.last, [self._process], given, site)
            happens = HAPPENING_TO_PROCESS
        elif function.names[:1] == ("process",):  # process.stdin
            happens = HAPPENING
        elif can_be_waited_for(function.module):
            happens = HAPPENING_TO_SERVERS if is_server(function.names) else HAPPENING
        elif goes_on(function.names):
            happens = events
        else:
            return
        if happened := [event for event in events if event in happens]:
            goes_on_with_it = not HANDING_OVER.isdisjoint(happened)
            handed = function.result if goes_on_with_it else NOT_KNOWN
            self._invoke_all(given.at(1), Given([], [handed]), site, this)

    def _call_special(
        self, function: Outside, this: list[Held], given: Given, site: Site
    ) -> list[Held] | None:
        """What gives something else than an object of its own, or None for any other function."""
        module, names, last = function.module, function.names, function.last
        if last in _REQUIRING and module in ("", "module"):
            return self._require(given, site)
        if names == ("Symbol",):
            return [Outside("", ("Symbol", f" {site.call.at}"))]
        if names == ("Symbol", "for"):
            return [Outside("", ("Symbol", name)) for name in given.at(0) if isinstance(name, str)]
        if module == "async_hooks" and last == "createHook":
            for hooks in given.at(0):
                self._invoke_all(self._one_of(hooks), Given([]), self._implied)
            return None
        if last == "createRequire" and module == "module":
            return [REQUIRE]
        if module == "vm" and names[:2] == ("Script", CALLED):  # its text was run already
            self._share(given.at(0))
            return None
        if last == "_compile" or (module == "vm" and last in _RUNS_TEXT):
            self._share(given.at(1))
            results = self._run_texts(given.at(0), site)
            return [function.result] if last == "Script" else results
        if module == "vm" and last == "compileFunction":
            return self._make_functions(Given(given.each[:1]), site)
        if module == "vm" and last == "createContext":
            self._share(given.at(0))
            return given.at(0)
        if module == "events" or names[:1] == ("EventTarget",):
            if site.is_new:
                return self._new_emitter(function, this, site)
            if this:
                return self._use_emitter(last, this, given, site)
        if module == "stream" and site.is_new:
            self._use_stream(this, given, site)
            return None
        if module == "util" and last in _GIVES_BACK:
            return given.at(0)
        if module == "util" and last == "inherits":
            return self._inherit(given, site)
        if is_compiler_helper(module) and last not in RUNS_STEPS:
            helper = _HELPERS.get((last or module.rpartition("/")[2]).lstrip("_"))
            return helper(self, given, site) if helper is not None else given.all()
        if (module, names) in _WORKERS:
            for text in self._open(given.at(0)):
                if isinstance(text, str) and is_data_url(text):
                    self._load(text, site.scope, site.call.at)
                elif isinstance(text, str) and "(" in text:  # else the name of a file
                    self._run_text(text, site.scope, site.call.at)
            return None
        if module:
            return None
        if names == ("process", "emit"):
            self._use_emitter(last, [self._process], given, site)
            return None
        if names == ("eval",):
            # Only a plain "eval(x)" knows the names around it.
            return self._run_texts(given.at(0), site, within=site.call.is_by_name)
        if names == ("Function",):
            return self._make_functions(given, site)
        if last in TIMERS and len(names) == 1:
            self._run_texts([held for held in given.at(0) if isinstance(held, str)], site)
            self._invoke_all(given.at(0), given.after(2), site)
            return [function.result]
        if special := _SPECIAL.get(names):
            return special(self, given, site)
        if names[:2] == ("Array", "prototype") and len(names) == 3:
            return self._call_method(Method(last), this, given, site)
        if site.is_new and len(names) == 1 and last in _LIST_CLASSES:
            return [self._new_list(last, given, site)]
        return None

    def _require(self, given: Given, site: Site) -> list[Held]:
        loaded = (
            self._load(name, site.scope, site.call.at) if isinstance(name, str) else NOT_KNOWN
            for name in self._open(given.at(0))
        )
        return list(dict.fromkeys(loaded))

    # Code in texts

    def _run_texts(self, texts: Iterable[Held], site: Site, *, within: bool = False) -> list[Held]:
        found: list[Held] = [NOT_KNOWN]
        for text in self._open(texts):
            if isinstance(text, str):
                found += self._run_text(text, site.scope, site.call.at, within=within)
        return found

    def _run_text(self, text: str, scope: Scope, at: int, *, within: bool = False) -> list[Held]:
        outer = scope if within else None
        key = (text, scope.part.file, at, outer)
        if key not in self._texts:
            self._texts[key] = None
            part = self._part_of(text, scope, at)
            if part is not None:
                if within:  # eval() knows the names around it
                    part.block.outer = scope.part.block
                self._texts[key] = self._run_file(part, outer)
        made = self._texts[key]
        return self._read(made.result) if made is not None else []

    def _share(self, contexts: Iterable[Held]) -> None:
        """``vm.runInNewContext(code, { f })``: the code knows f as a name."""
        for context in contexts:
            if isinstance(context, Thing):
                self._read(context.grown)
                for name, cell in list(context.fields.items()):
                    self._link(cell, self._globals.cell(name))

    def _part_of(self, text: str, scope: Scope, at: int) -> Part | None:
        around = scope.part.file
        if around.depth >= _MAX_CODE_DEPTH:
            self.reached.is_cut = True
            return None
        code = _source_of(text)
        root = JAVASCRIPT.parse(code, self._deadline).root_node
        part = whole_file(code, root, at if around.at is None else around.at)
        part.file.depth = around.depth + 1
        self.reached._files.setdefault(text, []).append(part)
        return part

    def _make_functions(self, given: Given, site: Site) -> list[Held]:
        """``new Function("a", "b", "return a + b")``, which only knows global names."""
        each = [[held for held in part if isinstance(held, str)] for part in given.each]
        if not each or any(len(part) != 1 for part in each):
            return [NOT_KNOWN]
        *parameters, code = (part[0] for part in each)
        text = function_code(parameters, code)
        key = (text, site.scope.part.file, site.call.at, None)
        if (made := self._texts.get(key)) is None:
            part = self._part_of(text, site.scope, site.call.at)
            if part is None:
                return [NOT_KNOWN]
            made = self._texts[key] = self._run_file(part)
        return self._read(made.result)

    # Emitters of events

    def _new_emitter(self, function: Outside, this: list[Held], site: Site) -> list[Held]:
        things = [held for held in this if isinstance(held, Thing)]
        if things:  # a class that is based on it
            return []
        thing = self._thing("emitter", site.call, site.scope)
        self._add(thing.bases, [function.result])
        return [thing]

    def _use_emitter(self, name: str, this: list[Held], given: Given, site: Site) -> list[Held]:
        for of in this:
            for event in given.at(0) if isinstance(of, Thing) else ():
                if not isinstance(event, str):
                    continue
                handlers = of.cell(_EVENT + event)
                if name in LISTENING:
                    self._add(handlers, given.at(1))
                    self._add(of.cell(_ANY_EVENT), given.at(1))
                elif name == "emit":
                    self._invoke_all(self._read(handlers), given.after(1), site, [of])
            if name == "dispatchEvent" and isinstance(of, Thing):
                self._invoke_all(self._read(of.cell(_ANY_EVENT)), given, site, [of])
        return this

    def _use_stream(self, this: list[Held], given: Given, site: Site) -> None:
        """Node calls these methods once something reads the stream or writes to it."""
        for options in self._open(given.at(0)):
            for name in STREAM_METHODS if isinstance(options, Thing) else ():
                self._invoke_all(self._get(options, name), Given([]), self._implied, this)
        for stream in this:
            for name in STREAM_METHODS if isinstance(stream, Thing) else ():
                self._invoke_all(self._get(stream, f"_{name}"), Given([]), self._implied, [stream])

    # Promises, lists and objects

    def _new_list(self, name: str, given: Given, site: Site) -> Thing:
        if name == "Array" and len(given.each) > 1:
            return self._list_with(given, site)[0]
        thing = self._thing(name, site.call, site.scope, is_list=True)
        thing.is_map = name == "Map"
        inside = self._in_lists(given.at(0)) if name != "Array" else []
        if name.endswith("Map"):
            self._put_pairs(thing, inside)
        else:
            self._put(thing, None, inside)
        return thing

    def _list_with(self, given: Given, site: Site) -> list[Held]:
        """``Array.of(a, b)``"""
        thing = self._in_order(list(given.each), "of", site)
        self._put(thing, None, given.rest)
        return [thing]

    def _promise(self, given: Given, site: Site) -> list[Held]:
        """``new Promise((resolve, reject) => ...)``"""
        cell = self._thing("promise", site.call, site.scope).some
        takes = Taker(cell)
        plain = Site(site.call, site.scope)
        self._invoke_all(given.at(0), Given([[takes], [_REJECTS]]), plain)
        return [NOT_KNOWN, *self._read(cell)]

    def _same(self, given: Given, _site: Site) -> list[Held]:
        return given.at(0)

    def _from_entries(self, given: Given, site: Site) -> list[Held]:
        made = self._thing("from entries", site.call, site.scope)
        self._put_pairs(made, self._in_lists(given.at(0)))
        return [made]

    def _put_pairs(self, thing: Thing, pairs: Collection[Held]) -> None:
        """Names with their values, as ``new Map()`` gets them."""
        for pair in self._open(pairs):
            if isinstance(pair, Thing):
                for key in self._get(pair, "0") or [NOT_KNOWN]:
                    self._put(thing, _as_name(key), self._get(pair, "1"))

    def _one(self, given: Given, _site: Site) -> list[Held]:
        return [one for held in given.at(0) for one in self._one_of(held)]

    def _assign(self, given: Given, _site: Site) -> list[Held]:
        others = self._open(given.after(1).all())
        for held in given.at(0):
            if others and (thing := self._inside(held, None)) is not None:
                self._add(thing.others, [other for other in others if other is not thing])
                for other in others if isinstance(held, Outside) else ():
                    if isinstance(other, Thing):
                        self._read(other.grown)
                        self._use_there(held, list(other.fields))
        return given.at(0)

    def _create(self, given: Given, site: Site) -> list[Held]:
        thing = self._thing("create", site.call, site.scope)
        self._add(thing.bases, given.at(0))
        for descriptors in given.at(1):
            self._define_all(thing, descriptors)
        return [thing]

    def _define_property(self, given: Given, _site: Site) -> list[Held]:
        names = self._open(given.at(1))
        for of in given.at(0):
            things = [self._inside(of, _as_name(name)) for name in names] or [of]
            for descriptor in given.at(2) if isinstance(things[0], Thing) else ():
                self._describe(things[0], names, descriptor)
            self._use_there(of, map(_as_name, names))
        return given.at(0)

    def _describe(self, thing: Thing, names: list[Held], descriptor: Held) -> None:
        for one in self._opened(descriptor):
            if not isinstance(one, Thing):
                continue
            # Compiled classes come as a list of descriptors that have their names with them.
            own = self._read(one.cell("key"))
            if own and set(own) <= set(names):
                chosen = own
            elif (names and not own) or self._doubt(_NO_NAME, thing, one):
                chosen = names or [NOT_KNOWN]
            else:
                continue
            for name in chosen:
                name = name if isinstance(name, str) else None
                self._put(thing, name, self._read(one.cell("value")))
                self._define(thing, name, self._read(one.cell("get")), "get")
                self._define(thing, name, self._read(one.cell("set")), "set")

    def _define_properties(self, given: Given, _site: Site) -> list[Held]:
        for of in given.at(0):
            if (thing := self._inside(of, None)) is not None:
                for descriptors in given.at(1):
                    self._define_all(thing, descriptors)
        return given.at(0)

    def _define_all(self, thing: Thing, descriptors: Held) -> None:
        if isinstance(descriptors, Thing):
            self._read(descriptors.grown)
            for name, cell in list(descriptors.fields.items()):
                for descriptor in self._read(cell):
                    self._describe(thing, [name], descriptor)

    def _inherit(self, given: Given, _site: Site) -> list[Held]:
        """One class is based on another."""
        for child in given.at(0):
            if not isinstance(child, Thing):
                continue
            self._add(child.bases, given.at(1))
            for prototype in self._get(child, "prototype"):
                if isinstance(prototype, Thing):
                    for parent in given.at(1):
                        self._add(prototype.bases, self._prototypes(parent))
        return given.at(0)

    def _create_class(self, given: Given, _site: Site) -> list[Held]:
        """A function that becomes a class, with what its objects have and what is static."""
        for function in given.at(0):
            prototypes = self._get(function, "prototype")
            for things, each in ((prototypes, given.at(1)), ([function], given.at(2))):
                for thing in things:
                    for descriptor in each if isinstance(thing, Thing) else ():
                        for name in (
                            self._get(OneOfMany(descriptor), "key")
                            if isinstance(descriptor, Thing)
                            else ()
                        ):
                            self._describe(thing, [name], OneOfMany(descriptor))
        return given.at(0)

    def _call_super(self, given: Given, site: Site) -> list[Held]:
        for function in given.at(1):
            for base in self._get_prototype(Given([[function]]), site):
                listed = Given([])
                self._spread(given.at(2), listed)
                self._construct(base, given.at(0), listed, site)
        return given.at(0)

    def _export_all(self, given: Given, site: Site) -> list[Held]:
        return self._assign(Given([given.at(1), given.at(0)]), site)

    def _set_prototype(self, given: Given, _site: Site) -> list[Held]:
        for thing in given.at(0):
            if isinstance(thing, Thing):
                self._add(thing.bases, [held for held in given.at(1) if held is not thing])
        return given.at(0)

    def _get_prototype(self, given: Given, _site: Site) -> list[Held]:
        return [
            base
            for thing in given.at(0)
            if isinstance(thing, Thing)
            for base in self._read(thing.bases)
            or [_PROTOTYPE if isinstance(thing, Function) else _EVERYTHING]
        ]

    def _buffer(self, given: Given, site: Site) -> list[Held]:
        """``Buffer.from("aHR0cHM=", "base64")`` is taken for the text in it."""
        arguments = self._texts_in(given, site)
        if not arguments:
            return []
        text, encoding = (*arguments, "utf8")[:2]
        lists = [held for held in given.at(0) if isinstance(held, Thing)]
        if len(lists) == 1:  # of numbers
            return self._made_by(
                from_codes(map(self._only_text, self._ordered(lists[0]) or ())), site
            )
        if text is not None and encoding is None:  # mostly one of these two
            return [text, *self._made_by(decoded(text, "base64"), site)]
        return self._made_by(None if text is None else decoded(text, encoding), site)

    def _change(self, given: Given, site: Site, change: Callable[[str], str | None]) -> list[Held]:
        arguments = self._texts_in(given, site)
        if not arguments:
            return []
        return self._made_by(None if arguments[0] is None else change(arguments[0]), site)

    def _decode(self, given: Given, site: Site) -> list[Held]:
        """``atob(text)``"""
        return self._change(given, site, lambda text: decoded(text, "base64"))

    def _unescape(self, given: Given, site: Site) -> list[Held]:
        return self._change(given, site, unescaped)

    def _as_text(self, given: Given, site: Site) -> list[Held]:
        return self._change(given, site, lambda text: text)

    def _from_codes(self, given: Given, site: Site) -> list[Held]:
        arguments = self._texts_in(given, site)
        return self._made_by(from_codes(arguments), site) if arguments else []

    def _revive(self, given: Given, site: Site) -> list[Held]:
        """``JSON.parse(text, function)``"""
        self._invoke_all(given.at(1), Given([[NOT_KNOWN], [NOT_KNOWN]]), site)
        return [NOT_KNOWN]

    def _keys_of(self, _given: Given, site: Site) -> list[Held]:
        return [self._list_of([NOT_KNOWN], "keys", site)]

    def _values_of(self, given: Given, site: Site) -> list[Held]:
        return [self._list_of(self._one(given, site), "values", site)]

    def _entries_of(self, given: Given, site: Site) -> list[Held]:
        return [self._pairs_of(held, site) for held in given.at(0)]

    def _from(self, given: Given, site: Site) -> list[Held]:
        """``Array.from(list, function)``"""
        one = self._one(given, site)
        if functions := given.at(1):
            one = self._invoke_all(functions, Given([one, [NOT_KNOWN]]), site)
        return [self._list_of(one, "from", site)]

    def _reflect_apply(self, given: Given, site: Site) -> list[Held]:
        listed = Given([])
        self._spread(given.at(2), listed)
        return [h for f in given.at(0) for h in self._invoke(f, given.at(1), listed, site)]

    def _reflect_construct(self, given: Given, site: Site) -> list[Held]:
        listed = Given([])
        self._spread(given.at(1), listed)
        return self._invoke_all(given.at(0), listed, Site(site.call, site.scope, True))

    def _reflect_get(self, given: Given, _site: Site) -> list[Held]:
        names = [name if isinstance(name, str) else None for name in given.at(1)]
        return [h for of in given.at(0) for name in names for h in self._get(of, name)]

    def _reflect_set(self, given: Given, _site: Site) -> list[Held]:
        for of in given.at(0):
            for name in given.at(1):
                self._store(of, name if isinstance(name, str) else None, given.at(2))
        return []

    def _proxy(self, given: Given, site: Site) -> list[Held]:
        thing = self._thing("proxy", site.call, site.scope)
        self._add(thing.others, given.at(0))
        for handler in given.at(1):
            if gives := self._get(handler, "get"):
                self._put(thing, None, [Accessor(function) for function in gives])
                self._add(self._getters.setdefault(_ANY, Cell()), gives)
            self._define(thing, _ANY, self._get(handler, "set"), "set")
            for name in PROXY_LOOKS:
                self._invoke_all(self._get(handler, name), Given([[thing]]), self._implied)
        calls = [
            held for handler in given.at(1) for n in PROXY_CALLS for held in self._get(handler, n)
        ]
        before = Given([[], given.at(0), [NOT_KNOWN]])  # without "this"
        return [
            thing,
            *(held for held in given.at(0) if not isinstance(held, Thing) or _is_callable(held)),
            *(self._bind(held, before, site) for held in calls if _is_callable(held)),
        ]


def _as_name(held: Held) -> str | None:
    """Of an attribute. None is for one that does not show."""
    if isinstance(held, Outside) and held.names[:1] == ("Symbol",):
        return ".".join(held.names)
    if held == _SHOWN_BY_NODE:
        return "Symbol.nodejs.util.inspect.custom"
    return held if isinstance(held, str) else None


def _is_callable(held: Held) -> bool:
    if isinstance(held, Outside):
        return held != NOT_KNOWN
    return isinstance(held, Function | Bound | Taker | Method | OneOfMany)


def _place(name: str) -> int | None:
    """A place in a list. Python refuses to read numbers with thousands of digits."""
    return int(name) if name.isdecimal() and len(name) < 10 else None


def _is_list(held: Held) -> bool:
    return isinstance(held, Thing) and held.is_list


def _can_wrap(held: Held | None) -> bool:
    for _ in range(_MAX_WRAPPED):
        if isinstance(held, Bound):
            held = held.function
        elif isinstance(held, Method):
            held = held.of
        else:
            return True
    return False


_STEP_NAME_RE = re.compile(r"regenerator", re.IGNORECASE)


def _runs_steps(function: Value | None) -> bool:
    """``regeneratorRuntime.wrap(f)``, with which Babel runs the steps of an "async" function.

    Often all of that is in the file, but it keeps f in so many places that nobody could follow it.
    """
    if not isinstance(function, Get) or function.name not in ("wrap", "w"):
        return False
    of = function.of
    while isinstance(of, Get | Call):
        of = of.of if isinstance(of, Get) else of.function
    return isinstance(of, Name) and _STEP_NAME_RE.search(of.text) is not None


_REJECTS = Taker(None)
# Stands for calls that the code does not write down, as of a function that gives an attribute.
_IMPLIED = Call(None, [], 0)
_WORKERS = frozenset({("worker_threads", ("Worker",)), ("", ("Worker",))})

_Work = Callable[[_Machine, Value, Scope], list[Held]]
_VALUES: Mapping[type, _Work] = {
    Unknown: _Machine._value_of_unknown,
    Name: _Machine._value_of_name,
    Get: _Machine._value_of_get,
    Call: _Machine._value_of_call,
    Load: _Machine._value_of_load,
    Make: _Machine._value_of_make,
    MakeObject: _Machine._value_of_object,
    MakeClass: _Machine._value_of_class,
    OneOf: _Machine._value_of_choice,
    Sum: _Machine._value_of_sum,
    Each: _Machine._value_of_each,
    Argument: _Machine._value_of_argument,
    This: _Machine._value_of_this,
    Super: _Machine._value_of_super,
    Itself: _Machine._value_of_itself,
}
_Special = Callable[[_Machine, Given, Site], list[Held]]
# What compilers take from a library. All others give back what they are given.
_HELPERS: Mapping[str, _Special] = {
    **dict.fromkeys(("extends", "inherits", "inheritsLoose"), _Machine._inherit),
    "createClass": _Machine._create_class,
    "getPrototypeOf": _Machine._get_prototype,
    "callSuper": _Machine._call_super,
    "exportStar": _Machine._export_all,
}
_SPECIAL: Mapping[tuple[str, ...], _Special] = {
    ("Promise",): _Machine._promise,
    ("Proxy",): _Machine._proxy,
    ("Object",): _Machine._same,
    **{("Object", name): _Machine._same for name in ("freeze", "seal", "preventExtensions")},
    ("Object", "assign"): _Machine._assign,
    ("Object", "create"): _Machine._create,
    ("Object", "defineProperties"): _Machine._define_properties,
    ("Object", "fromEntries"): _Machine._from_entries,
    ("URL",): _Machine._same,  # it stands for the text of the address
    **dict.fromkeys((("Buffer",), ("Buffer", "from")), _Machine._buffer),
    ("atob",): _Machine._decode,
    **{(name,): _Machine._unescape for name in ("unescape", "decodeURI", "decodeURIComponent")},
    ("String",): _Machine._as_text,
    **{("String", name): _Machine._from_codes for name in ("fromCharCode", "fromCodePoint")},
    **{("JSON", name): _Machine._revive for name in ("parse", "stringify")},
    **{(of, "defineProperty"): _Machine._define_property for of in ("Object", "Reflect")},
    **{(of, "setPrototypeOf"): _Machine._set_prototype for of in ("Object", "Reflect")},
    **{(of, "getPrototypeOf"): _Machine._get_prototype for of in ("Object", "Reflect")},
    ("Object", "keys"): _Machine._keys_of,
    ("Object", "getOwnPropertyNames"): _Machine._keys_of,
    ("Reflect", "ownKeys"): _Machine._keys_of,
    ("Object", "values"): _Machine._values_of,
    ("Object", "entries"): _Machine._entries_of,
    ("Array", "from"): _Machine._from,
    ("Array", "of"): _Machine._list_with,
    ("Reflect", "apply"): _Machine._reflect_apply,
    ("Reflect", "construct"): _Machine._reflect_construct,
    ("Reflect", "get"): _Machine._reflect_get,
    ("Reflect", "set"): _Machine._reflect_set,
    ("Promise", "resolve"): _Machine._same,
    **{("Promise", name): _Machine._same for name in ("all", "allSettled")},
    **{("Promise", name): _Machine._one for name in ("race", "any")},
}
