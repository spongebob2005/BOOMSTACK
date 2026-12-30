"""Decide which code of a package runs, given where Python starts.

From a block of code that runs, this follows the modules it loads and the names it uses, through the
files of the package. A function counts as called if running code calls it or gives it to something.
A method also needs its class to be used, as ``get`` and ``run`` are the names of many methods.

The answer leans towards more code: a name that only shows at run time stands for everything in the
module or object it is looked up in. What it can miss are functions that code outside of the package
finds and calls.

For a library of some size that is nearly all of its code. So for loading a file there is a second
answer, which leans to the other side and only follows what is plainly called.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from itertools import chain

from ..deadline import Deadline
from .py_ast import PythonAnalysis
from .py_flow import ALL
from .py_outline import ANY_OF, HOLDER, OBJECT, TOP, Class, split_prefix
from .syntax_tree import STEPS_PER_CHECK

# Decorators that only change or register a function. Any other one may call it on the spot. These
# names do not count if the package has a function of its own that is called the same.
_ONLY_WRAP = frozenset(
    {
        *("property", "staticmethod", "classmethod", "setter", "getter", "deleter"),
        *("wraps", "lru_cache", "cache", "cached_property", "total_ordering"),
        *("singledispatch", "singledispatchmethod", "contextmanager", "asynccontextmanager"),
        *("abstractmethod", "abstractproperty", "abstractclassmethod", "abstractstaticmethod"),
        *("overload", "override", "final", "runtime_checkable", "no_type_check", "deprecated"),
        *("dataclass", "unique", "coroutine", "fixture", "parametrize", "skipif", "skip"),
        *("command", "group", "option", "argument", "pass_context", "route", "task"),
        *("jit", "njit", "hybrid_property", "validator", "field_validator", "model_validator"),
    }
)
# Classes from elsewhere that call no method of the classes made from them. Others do, such as
# "Thread" and "NodeVisitor".
_ONLY_HOLD = frozenset(
    {
        *("object", "type", "ABC", "Generic", "Protocol", "NamedTuple", "TypedDict"),
        *("dict", "list", "tuple", "set", "frozenset", "str", "bytes", "int", "float"),
        *("Enum", "IntEnum", "StrEnum", "Flag", "IntFlag", "BaseException"),
    }
)
_ONLY_HOLD_ENDINGS = ("Error", "Exception", "Warning")
# Classes that make their objects as soon as the class exists.
_MADE_AT_ONCE = frozenset({"Enum", "IntEnum", "StrEnum", "Flag", "IntFlag"})
# Methods that Python itself calls, besides those with names such as "__init__": of what is in
# "sys.meta_path", and of "sys.stdout".
_CALLED_BY_PYTHON = frozenset(
    {"find_spec", "find_module", "load_module", "create_module", "exec_module", "write"}
)
# Starting an object of a class made from one of these calls its method "run".
_CALLS_RUN = frozenset({"Thread", "Process", "Timer"})
_PROPERTIES = frozenset({"property", "cached_property", "getter", "setter", "deleter"})
# What code can do with a class without using it as such: call an object of it, which "()" in front
# of its name stands for, or make another class of it. Each runs one method.
_EXTENDED = f"{HOLDER}__init_subclass__:"
# A module calls these by itself.
_MODULE_HOOKS = ("__getattr__", "__dir__")

# Beyond this, a name can come from any file that has it.
_MAX_STAR_FILES = 200

_Block = tuple[int, int]  # the number of a source, and that of a block or class in it
_Name = tuple[int, int, str]  # the same with a name that is used in the block


@dataclass(frozen=True, slots=True)
class Loaded:
    """An import, and what it leads to in the package."""

    blocks: frozenset[int]  # in which it is
    name: str | None  # what the file calls it
    runs: tuple[str, ...]
    files: tuple[str, ...]
    rest: tuple[str, ...]


@dataclass(slots=True, eq=False)
class Source:
    """One copy of a file, or a line of a ".pth" file, which runs on its own."""

    path: str  # for a line, one that no file can have
    analysis: PythonAnalysis
    line: int = 0  # the number of that line
    loaded: list[Loaded] = field(default_factory=list)
    names_files: tuple[str, ...] = ()  # if it can run files or change where modules come from
    decorated: dict[int, list[str]] = field(default_factory=dict)  # by block
    names: dict[str, list[Loaded]] = field(default_factory=dict)  # what imports call something
    takes_all: list[Loaded] = field(default_factory=list)
    modules: tuple[str, ...] = ()
    classes: dict[int, list[int]] = field(default_factory=dict)  # by the block they are in
    class_names: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class Start:
    """Code that runs without another file of the package asking for it."""

    path: str
    is_whole: bool = False  # what loads the file also calls the functions in it
    name: str = ""  # the function or class in it that is used


class Reach:
    def __init__(self, sources: Iterable[Source], deadline: Deadline) -> None:
        self._sources = list(sources)
        self._deadline = deadline
        self._by_path: dict[str, list[int]] = {}
        self._properties: set[str] = set()  # names that run something when they are only read
        own: set[str] = set()
        for number, source in enumerate(self._sources):
            self._by_path.setdefault(source.path, []).append(number)
            outline = source.analysis.outline
            own |= outline.defined
            self._properties.update(
                item.name
                for item in outline.decorated
                if not _PROPERTIES.isdisjoint(item.decorators)
            )
            self._properties.update(
                found.name for found in outline.classes if "__class_getitem__" in found.methods
            )
        self._by_name: dict[str, set[int]] = {}  # the files that have it at the top level
        self._set_attributes: dict[str, list[_Name]] = {}  # and what they are given
        self._star_files: dict[int, set[int] | None] = {}
        self._module_numbers: dict[int, tuple[frozenset[int], tuple[int, ...]]] = {}
        for number, source in enumerate(self._sources):
            self._index(source, own)
            outline = source.analysis.outline
            top = outline.blocks[TOP]
            for name in {*top.functions, *top.classes, *top.names, *source.names}:
                self._by_name.setdefault(name, set()).add(number)
            for name in outline.set_attributes:
                given = outline.shared.get(f".{name}", ())
                self._set_attributes.setdefault(name, []).extend(
                    (number, at, value) for at, value in given
                )

    def through_stars(self, number: int, name: str) -> set[int]:
        """The files from which ``from x import *`` can bring the name into this one, directly or
        through others."""
        if number not in self._star_files:
            self._star_files[number] = self._reached_by_stars(number)
        files = self._star_files[number]
        having = self._by_name.get(name, set())
        return having if files is None else having & files

    def modules_with(self, number: int, name: str) -> Iterable[int]:
        """The files that this one has loaded and that can have the name at their top level.

        Looked up from the name, because a file of a large package can load hundreds of others, and
        next to none of them have what one attribute is called.
        """
        loaded, with_stars = self.loaded_by(number)
        return chain(loaded.intersection(self._by_name.get(name, ())), with_stars)

    def loaded_by(self, number: int) -> tuple[frozenset[int], tuple[int, ...]]:
        """The files that this one loads, and those of them that take all names from others."""
        if number not in self._module_numbers:
            paths = self._sources[number].modules
            loaded = frozenset(n for path in paths for n in self._by_path.get(path, ()))
            with_stars = tuple(n for n in loaded if self._sources[n].takes_all)
            self._module_numbers[number] = loaded, with_stars
        return self._module_numbers[number]

    def _reached_by_stars(self, number: int) -> set[int] | None:
        found: set[int] = set()
        pending = [number]
        while pending:
            for loaded in self._sources[pending.pop()].takes_all:
                new = {n for path in loaded.files for n in self._by_path.get(path, ())} - found
                found |= new
                pending += new
                if len(found) > _MAX_STAR_FILES:
                    return None
        return found

    def _index(self, source: Source, own: set[str]) -> None:
        """``own`` are the names of everything that the package defines itself."""
        outline = source.analysis.outline
        imported = {loaded.name for loaded in source.loaded}
        source.class_names = frozenset(found.name for found in outline.classes)
        for which, found in enumerate(outline.classes):
            if found.bases:
                source.classes.setdefault(outline.block_of(found.first), []).append(which)
        starts = {block.first: number for number, block in enumerate(outline.blocks) if number}
        for item in outline.decorated:
            if any(
                name not in _ONLY_WRAP
                or name in own
                or name in imported  # from the package, where it can have another name
                or name in outline.set_attributes
                for name in item.decorators
            ):
                name = f"@{starts[item.body]}" if item.body in starts else item.name
                source.decorated.setdefault(outline.block_of(item.row), []).append(name)
        modules: dict[str, None] = {}
        for loaded in source.loaded:
            modules.update(dict.fromkeys(loaded.files))
            if loaded.rest[:1] == (ALL,):
                source.takes_all.append(loaded)
            elif loaded.name:
                source.names.setdefault(loaded.name, []).append(loaded)
        if outline.uses_itself:
            modules[source.path] = None
        source.modules = tuple(modules)

    def run(self, starts: Iterable[Start], *, by_framework: bool = False) -> _Run:
        """The code that runs from ``starts``. With ``by_framework``, something outside of the
        package uses the classes it is given, and can call every method of them."""
        return self._follow(_Run(self, by_framework), starts)

    def _follow(self, run: _Run, starts: Iterable[Start]) -> _Run:
        for start in starts:
            for number in self._by_path.get(start.path, ()):
                run.start(number, start)
        run.finish()
        return run

    def on_import(self) -> _Run:
        """The code that runs if every file is loaded."""
        return self.run(Start(source.path) for source in self._sources)

    def called_on_import(self) -> _Run:
        """The part of it that is plainly called."""
        return self._follow(_Calls(self), (Start(source.path) for source in self._sources))


def _through(prefix: str, given: str) -> str:
    """What a name with the prefix leads to if it is bound to ``given``."""
    return prefix + split_prefix(given)[1] if prefix else given


class _Run:
    def __init__(self, reach: Reach, by_framework: bool) -> None:
        self._reach = reach
        self._sources = reach._sources
        self._by_framework = by_framework
        self._blocks: dict[int, set[int]] = {}
        self._classes: set[_Block] = set()
        self._partly: set[tuple[int, int, str]] = set()  # the same, with the one method that runs
        self._methods: dict[str, list[_Block]] = {}  # of those classes, that nobody has named yet
        self._attributes: set[str] = set()
        self._done: set[_Name] = set()
        self._all_used: set[int] = set()  # files of which every function and class is
        self._pending: list[_Block] = []
        self._names: list[_Name] = []
        self._steps = 0

    def start(self, number: int, start: Start) -> None:
        self._load(number)
        if start.is_whole:
            for block in range(len(self._sources[number].analysis.outline.blocks)):
                self._add(number, block)
        if start.name.isidentifier():  # it can be any text from a file of the package
            self._names.append((number, TOP, start.name))

    def finish(self) -> None:
        while self._pending or self._names:
            self._steps += 1
            if self._steps % STEPS_PER_CHECK == 0:
                self._reach._deadline.check()
            if self._names:
                self._follow(*self._names.pop())
            else:
                self._go_through(*self._pending.pop())

    def _add(self, number: int, block: int) -> None:
        blocks = self._blocks.setdefault(number, set())
        if block not in blocks:
            blocks.add(block)
            self._pending.append((number, block))

    def _load(self, number: int) -> None:
        self._add(number, TOP)
        functions = self._sources[number].analysis.outline.blocks[TOP].functions
        for name in _MODULE_HOOKS:
            for block in functions.get(name, ()):
                self._add(number, block)

    def _load_file(self, path: str) -> None:
        for number in self._reach._by_path.get(path, ()):
            self._load(number)

    def _go_through(self, number: int, block: int) -> None:
        source = self._sources[number]
        outline = source.analysis.outline
        for loaded in source.loaded:
            if block in loaded.blocks:
                for path in loaded.runs:
                    self._load_file(path)
        for name in (*outline.used_in(block), *source.decorated.get(block, ())):
            if name.startswith("@"):
                self._add(number, int(name[1:]))
            elif name.startswith("?"):
                if name[1:] in self._reach._properties:
                    self._names += [(number, block, name[1:]), (number, block, f".{name[1:]}")]
            else:
                self._names.append((number, block, name))
        for which in source.classes.get(block, ()):
            found = outline.classes[which]
            self._use_bases(number, block, found, _EXTENDED)
            if any(base[-1] in _MADE_AT_ONCE for base in found.bases):
                self._use_class(number, block, which, "")
        if self._by_framework:
            for path in source.names_files if source.analysis.can_run_files else ():
                self._run_file(path)
            if block in source.analysis.open_blocks:
                self._use_any(number)

    def _run_file(self, path: str) -> None:
        """Run a file as a program, and not only load it."""
        for number in self._reach._by_path.get(path, ()):
            for block, found in enumerate(self._sources[number].analysis.outline.blocks):
                if not found.name:  # the top level, and what is below the main line
                    self._add(number, block)

    def _use_any(self, number: int) -> None:
        """The code uses something that only shows when it runs: it can be anything in the file or
        in those it has loaded."""
        self._use_all(number)
        self._use_all_in(self._sources[number].modules)

    def _use_all_in(self, paths: Iterable[str]) -> None:
        self._follow_in(paths, ANY_OF)

    def _use_all(self, number: int) -> None:
        if number in self._all_used:
            return
        self._all_used.add(number)
        source = self._sources[number]
        top = source.analysis.outline.blocks[TOP]
        for loaded in source.takes_all:
            self._use_all_in(loaded.files)
        for block in chain.from_iterable(top.functions.values()):
            self._add(number, block)
        for which in chain.from_iterable(top.classes.values()):
            self._use_class(number, TOP, which, "")
        for loaded in chain.from_iterable(source.names.values()):
            if loaded.rest:
                self._follow_in(loaded.files, loaded.rest[0])

    def _attribute(self, number: int, name: str) -> None:
        if name not in self._attributes:
            self._attributes.add(name)
            for block in self._methods.pop(name, ()):
                self._add(*block)
            self._names += self._reach._set_attributes.get(name, ())
        if name == "__subclasses__":
            self._use_any(number)
        self._follow_in_modules(number, "", name)

    def _is_new(self, number: int, block: int, name: str) -> bool:
        if (number, block, name) in self._done:
            return False
        self._done.add((number, block, name))
        return True

    def _follow(self, number: int, block: int, name: str) -> None:
        """What a name that is used in a block stands for."""
        prefix, plain = split_prefix(name)
        if not plain.isidentifier():
            # These stand for the same in every block. A large package uses the same few thousand
            # attributes in tens of thousands of blocks.
            if self._is_new(number, TOP, name):
                self._follow_shared(number, name, prefix, plain)
            return
        source = self._sources[number]
        while self._is_new(number, block, name) and not self._follow_here(number, block, name):
            if block == TOP:
                if source.takes_all:
                    found = self._reach.through_stars(number, plain) - {number}
                    self._names += [(n, TOP, name) for n in found]
                return
            block = source.analysis.outline.blocks[block].around

    def _follow_shared(self, number: int, name: str, prefix: str, plain: str) -> None:
        """The same for an attribute or an expression."""
        source = self._sources[number]
        given = source.analysis.outline.shared.get(plain, ())
        self._names += [(number, at, _through(prefix, value)) for at, value in given]
        if name.startswith("."):
            self._attribute(number, name[1:])
        elif plain.startswith("."):
            self._follow_in_modules(number, prefix, plain[1:])
        elif prefix and not plain:
            self._use_all(number)
        elif plain == "=":
            self._use_any(number)

    def _follow_here(self, number: int, block: int, name: str) -> bool:
        """The same, if the name belongs to this very block."""
        source = self._sources[number]
        here = source.analysis.outline.blocks[block]
        prefix, name = split_prefix(name)
        self._names += [
            (number, block, _through(prefix, given)) for given in here.names.get(name, ())
        ]
        for function in here.functions.get(name, ()) if not prefix.startswith(HOLDER) else ():
            self._add(number, function)
        for found in here.classes.get(name, ()):
            self._use_class(number, block, found, prefix)
        is_anywhere = block == TOP and name in source.analysis.outline.set_outside
        imported = [
            loaded for loaded in source.names.get(name, ()) if is_anywhere or block in loaded.blocks
        ]
        for loaded in imported:
            if loaded.rest:
                self._follow_in(loaded.files, _through(prefix, loaded.rest[0]))
            elif prefix == ANY_OF:
                self._use_all_in(loaded.files)
        # Other names can be bound for a part of the block only, as in a comprehension or a class.
        return name in here.own

    def _follow_in(self, paths: Iterable[str], name: str) -> None:
        for path in paths:
            self._names += [(number, TOP, name) for number in self._reach._by_path.get(path, ())]

    def _follow_in_modules(self, number: int, prefix: str, name: str) -> None:
        found = self._reach.modules_with(number, name)
        self._names += [(n, TOP, prefix + name) for n in found]

    def _use_class(self, number: int, scope: int, which: int, prefix: str) -> None:
        found = self._sources[number].analysis.outline.classes[which]
        if prefix == ANY_OF:
            for block in chain.from_iterable(found.methods.values()):
                self._add(number, block)
            self._use_bases(number, scope, found, prefix)
            return
        if prefix and (number, which, prefix) not in self._partly:
            self._partly.add((number, which, prefix))
            method = "__call__" if prefix == OBJECT else prefix[len(HOLDER) : -1]
            for block in found.methods.get(method, ()):
                self._add(number, block)
            if method not in found.methods:
                self._use_bases(number, scope, found, prefix)
        if prefix.startswith(HOLDER):
            return
        if (number, which) in self._classes:
            return
        self._classes.add((number, which))
        can_be_called = self._by_framework or self._is_from_elsewhere(number, found)
        for name, blocks in found.methods.items():
            is_called = (
                can_be_called
                or self._is_named(number, name)
                or (name.startswith("__") and name.endswith("__") and name != "__call__")
                or name in _CALLED_BY_PYTHON
            )
            for block in blocks:
                if is_called:
                    self._add(number, block)
                else:
                    self._methods.setdefault(name, []).append((number, block))
        self._use_bases(number, scope, found)

    def _is_named(self, number: int, name: str) -> bool:
        """Whether running code uses an attribute that can be this method of a class in the
        file."""
        return name in self._attributes

    def _is_from_elsewhere(self, number: int, found: Class) -> bool:
        """Whether code outside of the package can call the methods, as it made the base class."""
        source = self._sources[number]
        return any(
            base[-1] not in _ONLY_HOLD
            and not base[-1].endswith(_ONLY_HOLD_ENDINGS)
            and base[0] not in source.names
            and base[0] not in source.class_names
            and not source.takes_all
            for base in found.bases
        )

    def _use_bases(self, number: int, scope: int, found: Class, prefix: str = "") -> None:
        for base in found.bases:
            if len(base) == 1:
                self._names.append((number, scope, prefix + base[0]))
            else:
                self._follow_in_modules(number, prefix, base[-1])

    def reached(self) -> Iterator[tuple[Source, set[int]]]:
        """Each source of which something runs, with its blocks that do."""
        for number, blocks in self._blocks.items():
            yield self._sources[number], blocks


class _Calls(_Run):
    """Only what is called, and not what is just named, or given to a decorator or a class.

    Code can call a function in many ways that this does not see. It is for findings that would be
    wrong about too many libraries if every function counted that an import could call.
    """

    def __init__(self, reach: Reach) -> None:
        super().__init__(reach, by_framework=False)
        self._callers: dict[str, set[int]] = {}  # by attribute: the files that call it

    def _go_through(self, number: int, block: int) -> None:
        called = self._sources[number].analysis.outline.called_in(block)
        self._names += [(number, block, name) for name in called]

    def _attribute(self, number: int, name: str) -> None:
        callers = self._callers.setdefault(name, set())
        if number in callers:
            return
        callers.add(number)
        waiting = self._methods.pop(name, [])
        for method in waiting:
            if self._knows(number, method[0]):
                self._add(*method)
            else:
                self._methods.setdefault(name, []).append(method)
        self._follow_in_modules(number, "", name)

    def _knows(self, number: int, other: int) -> bool:
        """Whether a file can have an object of a class in the other one."""
        return number == other or other in self._reach.loaded_by(number)[0]

    def _is_named(self, number: int, name: str) -> bool:
        return any(self._knows(caller, number) for caller in self._callers.get(name, ()))

    def _is_from_elsewhere(self, number: int, found: Class) -> bool:
        return any(base[-1] in _CALLS_RUN for base in found.bases)
