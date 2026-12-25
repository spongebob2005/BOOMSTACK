"""What the analysers of every language need to walk a tree-sitter syntax tree safely.

The source is untrusted. It can be made to take long, so parsing and walking check the deadline,
and none of the helpers does work for one node that grows with the size of the file.
"""

from __future__ import annotations

import threading
from collections.abc import Iterable, Iterator
from typing import TypeVar

from tree_sitter import Language, Node, Parser, Tree

from ..deadline import Deadline

EXCERPT_CHARS = 160
# Nodes, lines or strings between two looks at the clock: a few milliseconds of work.
STEPS_PER_CHECK = 1000
# The parser asks for the source in pieces, because it only reports its progress when it does.
_PARSER_READ_BYTES = 64 * 1024

T = TypeVar("T")


class SourceParser(threading.local):
    """One parser per thread: a parser keeps state while it works and must not be shared."""

    def __init__(self, language: Language) -> None:
        self._parser = Parser(language)

    def parse(self, source: bytes, deadline: Deadline) -> Tree:
        def progress(*_: object) -> bool:
            deadline.check()
            return False  # go on

        try:
            return self._parser.parse(
                lambda at, _: source[at : at + _PARSER_READ_BYTES], progress_callback=progress
            )
        except BaseException:
            # Without this, the parser would go on with this file when it is given the next one.
            self._parser.reset()
            raise


class Excerpts:
    """The shortened source lines shown as evidence.

    Each is made once: a minified file can hold hundreds of thousands of strings on one line, and
    copying that line for every one of them would take hours.
    """

    def __init__(self, source: str) -> None:
        self._lines = source.split("\n")  # as the parser counts them
        self._made: dict[int, str] = {}

    def __getitem__(self, row: int) -> str:
        if row not in self._made:
            line = self._lines[row] if 0 <= row < len(self._lines) else ""
            self._made[row] = line.strip()[:EXCERPT_CHARS]
        return self._made[row]


def node_text(source: bytes, node: Node | None) -> str:
    """The source text of ``node``, or "" for None.

    Not ``node.text``: for a source that the parser reads in pieces, that reads a whole piece again
    for every node.
    """
    if node is None:
        return ""
    return source[node.start_byte : node.end_byte].decode("utf-8", "replace")


def in_time(items: Iterable[T], deadline: Deadline) -> Iterator[T]:
    """The same items, until the deadline."""
    for index, item in enumerate(items):
        if index % STEPS_PER_CHECK == 0:
            deadline.check()
        yield item
