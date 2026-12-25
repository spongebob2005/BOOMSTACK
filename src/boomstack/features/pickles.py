"""Read which functions and classes a pickle names, without loading it.

Loading a pickle calls what it names, with arguments that are in it as well: ``os.system`` and a
command are enough. The format is a list of small steps, which ``pickletools`` takes apart without
doing any of them.
"""

from __future__ import annotations

import io
import pickletools
import re
import struct
import sys
from collections.abc import Callable
from itertools import pairwise
from typing import NamedTuple

from .py_names import CAPABILITIES, known_name
from .schema import Capability

# Whether the package has a module with this dotted name.
HasModule = Callable[[str], bool]

PICKLE = "pickle"
_HARMFUL = frozenset({Capability.PROCESS, Capability.NETWORK, Capability.DYNAMIC_CODE})
OWN_PICKLE = "pickle of its own classes"

_START_RE = re.compile(rb"\x80[\x00-\x05]")
# The first formats are plain text without a mark at the start. They name a function on two lines.
_NAME_RE = re.compile(rb"[ci]([A-Za-z_][\w.]{0,100}+)\n([A-Za-z_][\w.]{0,100}+)\n")
_SHORT_TEXT_RE = re.compile(rb"\x8c(.)([\w.]{1,100}+)", re.DOTALL)
_STACK_NAME = b"\x93"  # the later way: it takes the two texts before it
_CALL_RE = re.compile(rb"[t)\x85-\x87]R")
_MODULE_RE = re.compile(r"[^\W\d]\w*(?:\.[^\W\d]\w*)*")
_MAX_STEPS = 100_000
_MODULES_OF_PYTHON = sys.stdlib_module_names | {"__builtin__", "copy_reg", "commands"}
# Nothing runs when they are called, whatever they are given. The second module is what the first
# was in Python 2; "_reconstructor" makes an empty object of a class, which the pickle names too.
_HARMLESS = frozenset(
    f"{module} {name}"
    for module in ("builtins", "__builtin__")
    for name in (
        *("object", "bool", "int", "float", "complex", "str", "bytes", "bytearray"),
        *("list", "tuple", "dict", "set", "frozenset", "slice"),
    )
) | {"copyreg _reconstructor", "copy_reg _reconstructor"}
_CALLS = frozenset({"REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX"})
_MAKES_ARGUMENTS = frozenset({"MARK", "EMPTY_TUPLE", "TUPLE1", "TUPLE2", "TUPLE3"})
_REMEMBERS = frozenset({"PUT", "BINPUT", "LONG_BINPUT"})
_RECALLS = frozenset({"GET", "BINGET", "LONG_BINGET"})
_TEXTS = frozenset(
    {
        *("UNICODE", "SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8"),
        *("STRING", "SHORT_BINSTRING", "BINSTRING"),  # of Python 2, loaded as text
    }
)


class Pickle(NamedTuple):
    kind: str  # PICKLE, OWN_PICKLE or "" if there is nothing to report
    # What it calls in the package and the texts in it, as Python code. A module of the package can
    # have imported "os.system", which then has that name as well.
    code: str = ""


_NONE = Pickle("")
_FOREIGN = Pickle(PICKLE)


def read_pickle(data: bytes, has_module: HasModule) -> Pickle:
    """Tell a pickle that only names what is in the package from any other one."""
    is_marked = _START_RE.match(data) is not None
    if not is_marked and not _NAME_RE.search(data):
        return _NONE
    names, texts, has_calls, rest = _read(data)
    is_whole = rest is None
    if is_marked:
        is_cut = not is_whole and not (_STACK_NAME in rest or _NAME_RE.search(rest))
        if is_cut and not names:
            return _NONE  # any two bytes can look like the mark
    elif not is_whole:
        # What comes before an error has been done by then. But a text that is no pickle can start
        # like one, so the name has to be one that exists.
        modules = {name.partition(" ")[0].partition(".")[0] for name in names if has_calls}
        if _CALL_RE.search(rest):
            modules |= {name.partition(b".")[0].decode() for name, _ in _NAME_RE.findall(rest)}
        return _NONE if modules.isdisjoint(_MODULES_OF_PYTHON) else _FOREIGN
    elif not has_calls:
        return _NONE
    if not is_whole or not all(_is_own(name, has_module) for name in names):
        return _FOREIGN
    own = (name.split(" ") for name in sorted(names - _HARMLESS))
    calls = [f"from {module} import {name}\n{name}()\n" for module, name in own]
    # In the older format, all it holds can be read in the source.
    return Pickle(OWN_PICKLE if is_marked else "", "".join([*calls, repr(texts)]))


def harmful_call(data: bytes) -> str:
    """A function that the pickle calls and that runs something or reaches outside, or ""."""
    if _START_RE.match(data) is None and not _NAME_RE.search(data):
        return ""
    names, _, has_calls, rest = _read(data)
    if rest:
        # After an error or too many steps, two texts in a row can be a module and a name.
        texts = [text[: length[0]] for length, text in _SHORT_TEXT_RE.findall(rest)]
        pairs = [*_NAME_RE.findall(rest), *pairwise(texts)]
        names |= {f"{module.decode()} {name.decode()}" for module, name in pairs}
        has_calls |= _CALL_RE.search(rest) is not None
    for name in sorted(names) if has_calls else ():
        parts = name.replace("__builtin__ ", "builtins ").replace(" ", ".").split(".")
        module = "os" if parts[0] in ("posix", "nt") else parts[0]
        known = known_name([module, *parts[1:]])
        if known and (CAPABILITIES[known] in _HARMFUL or module in ("os", "shutil")):
            return ".".join(parts)
    return ""


def _is_own(name: str, has_module: HasModule) -> bool:
    if name in _HARMLESS:
        return True
    module, _, attribute = name.partition(" ")
    # "own.module" and "os.system": a name with a dot leads to what the module has imported.
    if not attribute.isidentifier() or not _MODULE_RE.fullmatch(module):
        return False
    return module.partition(".")[0] not in _MODULES_OF_PYTHON and has_module(module)


def _read(data: bytes) -> tuple[set[str], list[str], bool, bytes | None]:
    """The names in ``data`` as "module name", with "" for one that cannot be told, the texts in
    it, whether anything is called, and None if it was read to its end.

    If not, the last value is the rest that Python may still read: it takes some arguments that
    ``pickletools`` refuses, such as a text in another encoding. At an unknown step, both stop.
    """
    names: set[str] = set()
    texts: list[str] = []
    calls = has_arguments = False
    memo: dict[int, str | None] = {}
    # The last two values, None for one that is not a text. A name takes both of them.
    last: tuple[str | None, str | None] = (None, None)
    stream = io.BytesIO(data)
    done = 0
    try:
        for count, (step, argument, _) in enumerate(pickletools.genops(stream)):
            kind = step.name
            done = stream.tell()
            if count > _MAX_STEPS:
                return names | {""}, texts, calls, data[done:]
            if kind == "STOP":
                return names, texts, calls, None
            if kind in _REMEMBERS:
                memo[argument] = last[1]
                continue
            if kind == "MEMOIZE":
                memo[len(memo)] = last[1]
                continue
            if kind in ("GLOBAL", "INST"):
                names.add(argument)
            elif kind == "STACK_GLOBAL":
                names.add(" ".join(last) if None not in last else "")
            elif kind.startswith("EXT"):
                names.add("")  # a number that stands for a name
            calls |= kind in _CALLS and has_arguments
            has_arguments |= kind in _MAKES_ARGUMENTS
            value = memo.get(argument) if kind in _RECALLS else None
            if kind in _TEXTS:
                value = argument
                texts.append(argument)
            last = (last[1], value)
    except (ValueError, struct.error, IndexError, OverflowError):
        pass
    rest = data[done:]
    return names, texts, calls, rest if rest[:1].decode("latin-1") in pickletools.code2op else b""
