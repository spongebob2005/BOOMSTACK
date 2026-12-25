"""Find the names a Python file uses by patterns, where a syntax tree cannot be had or trusted.

Without a tree nobody can tell a comment or a string from code, so everything counts as code: words
in comments and strings are found as well. A comment can also stand in the middle of a statement,
so the text is gone through a second time without what follows a "#".

Strings are not put together here. A function that looks up or loads what it is told is followed if
it is given a plain string, and reported if it is given anything else.

No pattern here goes back over text that it has read, so the time grows with the size of the file.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass

from ..deadline import Deadline
from .py_flow import ANY_MODULE, RELATIVE, Chain, NameFlow, Use
from .py_names import (
    ATTRIBUTE_METHODS,
    GETTERS,
    IMPORTERS,
    KEY_GETTERS,
    KEY_METHODS,
    VIEWS,
    plain_name,
)
from .syntax_tree import in_time

_NAME = r"[^\W\d]\w*+"
_CHAIN = rf"{_NAME}(?:\s*+\.\s*+{_NAME})*+"
_IMPORTED = rf"{_CHAIN}(?:\s++as\s++{_NAME})?+"
_IMPORTED_LIST = rf"{_IMPORTED}(?:\s*+,\s*+{_IMPORTED})*+"
# A string without escapes, no longer than a name can be.
_QUOTED = r"""[rRuUbB]?+(?:'([^'\\\n]{0,200}+)'|"([^"\\\n]{0,200}+)")"""
_CODE_RE = re.compile(
    rf"\bfrom\b\s*+(?P<module>\.[.\s]*+(?!import\b)(?:{_CHAIN})?+|\.[.\s]*+|{_CHAIN})\s*+"
    rf"\bimport\b[\s(]*+(?:(?P<all>\*)|(?P<names>{_IMPORTED_LIST}))"
    rf"|\bimport\b\s*+(?P<modules>{_IMPORTED_LIST})"
    rf"|(?P<chain>{_CHAIN})"
    rf"|[)\]}}]\s*+\[\s*+{_QUOTED}\s*+\]"
)
_COMMENT_RE = re.compile(r"#[^\n]*+")
_CALL_RE = re.compile(r"\s*+\(\s*+(\))?")
# Up to two arguments: an object, which is a name, and a string.
_ARGUMENTS_RE = re.compile(
    rf"\s*+\(\s*+(?:(?P<object>{_CHAIN})\s*+(?:(?P<more>,)\s*+|(?=\))))?+"
    rf"(?:{_NAME}\s*+=\s*+)?+(?:{_QUOTED}\s*+(?=[,)]))?+"
)
_KEY_RE = re.compile(rf"\s*+\[\s*+(?:{_QUOTED}\s*+\])?+")
# What gives a value to the name in front of it, also in brackets: "x = (os" and "x = ().a".
_GIVES_RE = re.compile(r":?=[\s()\[\]{}.]*+")
_LOOKUPS = IMPORTERS.keys() | GETTERS.keys() | KEY_GETTERS.keys() | VIEWS
_MAX_ROUNDS = 10


@dataclass(frozen=True, slots=True)
class _Lookup:
    """A call that looks something up if its function turns out to be one that does."""

    function: Chain
    row: int
    looked_in: Chain | None
    name: str | None  # None if it is not a plain string
    target: str | None  # the name that is given to the result


def find_names(code: str, names: NameFlow, deadline: Deadline) -> None:
    line_starts = [0]
    for match in in_time(re.finditer("\n", code), deadline):
        line_starts.append(match.end())
    # Every replacement is as long as what it replaces, so that positions stay the same.
    code = code.replace("\\\n", " \n")
    lookups: dict[_Lookup, None] = {}
    try:
        _find(code, names, lookups, line_starts, deadline)
        if "#" in code:
            without = _COMMENT_RE.sub(lambda m: " " * len(m.group()), code)
            _find(without, names, lookups, line_starts, deadline)
    finally:
        _look_up(list(lookups), names, deadline)


def _look_up(lookups: list[_Lookup], names: NameFlow, deadline: Deadline) -> None:
    """What one lookup gives can be the function of the next, so this goes in rounds."""
    for _ in range(_MAX_ROUNDS):
        names.spread(deadline)
        rest = []
        for lookup in in_time(lookups, deadline):
            functions = names.stands_for(lookup.function) & _LOOKUPS
            for function in sorted(functions):
                _follow(lookup, function, names)
            if not functions:
                rest.append(lookup)
        if len(rest) == len(lookups):
            return
        lookups = rest


def _follow(lookup: _Lookup, function: str, names: NameFlow) -> None:
    name, row = lookup.name, lookup.row
    looked_in = lookup.looked_in or ("",)
    if function in IMPORTERS:
        if name is None:
            names.report(function, row)
            if lookup.target:
                names.chosen_at_run_time(lookup.target)
        elif parts := _parts(name.replace(":", ".")):
            level = len(name) - len(name.lstrip("."))
            names.imports((RELATIVE, *parts) if level else parts, row, lookup.target, level)
    elif function in VIEWS:
        if lookup.target:
            names.bind(lookup.target, looked_in)
        if function == "builtins.vars":
            names.use((*looked_in, "__dict__"), row)
    elif function in KEY_GETTERS:
        _key(looked_in, name, names, row)
    elif name is None:
        names.unresolved(lookup.looked_in or (ANY_MODULE,), row, function)
    elif parts := _parts(name):
        names.use((*looked_in, *parts), row)
        if lookup.target:
            names.bind(lookup.target, (*looked_in, *parts))


def _find(
    code: str,
    names: NameFlow,
    lookups: dict[_Lookup, None],
    line_starts: list[int],
    deadline: Deadline,
) -> None:
    before: str | None = None  # the name in front, to which a "=" gives a value
    end = 0
    for match in in_time(_CODE_RE.finditer(code), deadline):
        row = bisect_right(line_starts, match.start()) - 1
        if match["chain"] is None:
            if match["module"] is None and match["modules"] is None:  # vars(os)["system"]
                name = plain_name(_quoted(match) or "")
                names.use(("", name), row, Use.KEY)
                names.use((name,), row)  # globals()["os"]
                continue
            _imports(match, names, row)
            continue
        between = code[end : match.start()].strip()
        end = match.end()
        chain = _parts(match["chain"])
        if between.rstrip(" \t\n\f()").endswith("."):
            chain = ("", *chain)  # an attribute of something other than a name
        target = before if _GIVES_RE.fullmatch(between.lstrip(") \t\n\f")) else None
        if target is not None:
            names.bind(target, chain)
        before = chain[-1]
        call = _CALL_RE.match(code, end)
        how = Use.NAMED if call is None else Use.CALLED_EMPTY if call[1] else Use.CALLED
        if target is not None and call is None:
            how = Use.BOUND
        names.use(chain, row, how)
        if how is Use.CALLED:
            _call(_ARGUMENTS_RE.match(code, end), chain, names, lookups, row, target)
        elif key := _KEY_RE.match(code, end):
            _key(chain, _quoted(key), names, row)


def _call(
    arguments: re.Match[str],
    chain: Chain,
    names: NameFlow,
    lookups: dict[_Lookup, None],
    row: int,
    target: str | None,
) -> None:
    name = _quoted(arguments)
    looked_in = _parts(arguments["object"]) if arguments["object"] else None
    lookups[_Lookup(chain, row, looked_in, name, target)] = None
    if len(chain) == 1:
        return
    if chain[-1] in KEY_METHODS:
        _key(chain[:-1], name, names, row)
    elif chain[-1] in ATTRIBUTE_METHODS:
        if looked_in is None or not arguments["more"]:
            looked_in = chain[:-1]
        if name is None:
            names.unresolved(looked_in, row, "builtins.getattr")
        else:
            names.use((*looked_in, *_parts(name)), row)


def _key(chain: Chain, name: str | None, names: NameFlow, row: int) -> None:
    if name is None:
        names.unresolved(chain, row, "builtins.getattr", is_key=True)
    else:
        names.use((*chain, plain_name(name)), row, Use.KEY)


def _quoted(match: re.Match[str]) -> str | None:
    """The text of the string that the pattern has found, if it has."""
    return next((text for text in match.groups()[-2:] if text is not None), None)


def _imports(match: re.Match[str], names: NameFlow, row: int) -> None:
    if match["modules"] is not None:
        for module, alias in _imported(match["modules"]):
            names.imports(module, row, alias)
            if alias is None:
                names.imports(module[:1], row, module[0])
        return
    written = match["module"]
    after_dots = written.lstrip(". \t\n\f")
    module = _parts(after_dots)
    level = written[: len(written) - len(after_dots)].count(".")
    if level:
        module = (RELATIVE, *module)
    if match["all"]:
        names.imports_all(module, row, level)
        return
    for name, alias in _imported(match["names"]):
        names.imports((*module, *name), row, alias or name[-1], level)


def _imported(listed: str) -> list[tuple[Chain, str | None]]:
    found = []
    for item in listed.split(","):
        name, _, alias = re.sub(r"\s++", " ", item).strip().partition(" as ")
        found.append((_parts(name), plain_name(alias) or None))
    return found


def _parts(dotted: str) -> Chain:
    return tuple(plain_name(part) for part in re.split(r"[\s.]++", dotted) if part)
