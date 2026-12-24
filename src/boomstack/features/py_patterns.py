"""Find the names a Python file uses by patterns, where a syntax tree cannot be had or trusted.

Without a tree nobody can tell a comment or a string from code, so everything counts as code: words
in comments and strings are found as well. A comment can also stand in the middle of a statement,
so the text is gone through a second time without what follows a "#".

No pattern here goes back over text that it has read, so the time grows with the size of the file.
"""

from __future__ import annotations

import re
from bisect import bisect_right

from ..deadline import Deadline
from .py_flow import RELATIVE, Chain, NameFlow, Use
from .py_names import plain_name
from .syntax_tree import in_time

_NAME = r"[^\W\d]\w*+"
_CHAIN = rf"{_NAME}(?:\s*+\.\s*+{_NAME})*+"
_IMPORTED = rf"{_CHAIN}(?:\s++as\s++{_NAME})?+"
_IMPORTED_LIST = rf"{_IMPORTED}(?:\s*+,\s*+{_IMPORTED})*+"
_CODE_RE = re.compile(
    rf"\bfrom\b\s*+(?P<module>\.[.\s]*+(?!import\b)(?:{_CHAIN})?+|\.[.\s]*+|{_CHAIN})\s*+"
    rf"\bimport\b[\s(]*+(?:(?P<all>\*)|(?P<names>{_IMPORTED_LIST}))"
    rf"|\bimport\b\s*+(?P<modules>{_IMPORTED_LIST})"
    rf"|(?P<chain>{_CHAIN})"
)
_COMMENT_RE = re.compile(r"#[^\n]*+")
_CALL_RE = re.compile(r"\s*+\(\s*+(\))?")


def find_names(code: str, names: NameFlow, deadline: Deadline) -> None:
    line_starts = [0]
    for match in in_time(re.finditer("\n", code), deadline):
        line_starts.append(match.end())
    # Every replacement is as long as what it replaces, so that positions stay the same.
    code = code.replace("\\\n", " \n")
    _find(code, names, line_starts, deadline)
    if "#" in code:
        without = _COMMENT_RE.sub(lambda m: " " * len(m.group()), code)
        _find(without, names, line_starts, deadline)


def _find(code: str, names: NameFlow, line_starts: list[int], deadline: Deadline) -> None:
    before: str | None = None  # the name in front, to which a "=" gives a value
    end = 0
    for match in in_time(_CODE_RE.finditer(code), deadline):
        row = bisect_right(line_starts, match.start()) - 1
        if match["chain"] is None:
            _imports(match, names, row)
            before = None
            continue
        between = code[end : match.start()].strip(" \t\n\f()")
        end = match.end()
        chain = _parts(match["chain"])
        if between.endswith("."):
            chain = ("", *chain)  # an attribute of something other than a name
        given = between in ("=", ":=")
        if given and before is not None:
            names.bind(before, chain)
        before = chain[-1]
        call = _CALL_RE.match(code, end)
        how = Use.NAMED if call is None else Use.CALLED_EMPTY if call[1] else Use.CALLED
        if given and call is None:
            how = Use.BOUND
        names.use(chain, row, how)


def _imports(match: re.Match[str], names: NameFlow, row: int) -> None:
    if match["modules"] is not None:
        for module, alias in _imported(match["modules"]):
            names.imports(module, row, alias)
            if alias is None:
                names.imports(module[:1], row, module[0])
        return
    written = match["module"]
    module = _parts(written.lstrip(". \t\n\f"))
    if written.startswith("."):
        module = (RELATIVE, *module)
    if match["all"]:
        names.imports_all(module, row)
        return
    for name, alias in _imported(match["names"]):
        names.imports((*module, *name), row, alias or name[-1])


def _imported(listed: str) -> list[tuple[Chain, str | None]]:
    found = []
    for item in listed.split(","):
        name, _, alias = re.sub(r"\s++", " ", item).strip().partition(" as ")
        found.append((_parts(name), plain_name(alias) or None))
    return found


def _parts(dotted: str) -> Chain:
    return tuple(plain_name(part) for part in re.split(r"[\s.]++", dotted) if part)
