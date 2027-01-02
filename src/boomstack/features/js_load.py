"""What a JavaScript file names and does as soon as it is loaded, as observations.

``js_ast`` finds where the code names a secret or an address, wherever that is in the file.
``js_reach`` finds which code runs when the file is loaded, and which calls then use the network.
This puts the two together. Loading "https" is no use of the network here, and neither is a function
with a request that nobody has called yet.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..deadline import NO_DEADLINE, Deadline
from .js_ast import (
    KIND_CAPABILITIES,
    MAX_OBSERVATIONS_PER_KIND,
    FileAnalysis,
    analyse_js,
    check_text,
)
from .js_nodes import as_node_reads
from .js_reach import Reached, follow_load
from .schema import KIND_ENV, KIND_NETWORK_CALL, KIND_SECRET_VARIABLE, Observation
from .syntax_tree import Excerpts

_TEXT = "text.js"  # eval() and the like know no TypeScript


@dataclass(frozen=True, slots=True)
class AtLoad:
    observations: tuple[Observation, ...] = ()
    is_cut: bool = False  # the code was not followed to its end, so there can be more


def seen_at_load(
    analysis: FileAnalysis,
    source: str,
    *,
    deadline: Deadline = NO_DEADLINE,
    for_bun: bool = False,
) -> AtLoad:
    """``analysis`` is what ``analyse_js`` gave for this source.

    Nothing is known about a file that got only the regex pass, as that has no syntax tree.
    """
    if analysis.method != "ast":
        return AtLoad(is_cut=True)
    reached = follow_load(source, grammar=analysis.grammar, deadline=deadline)
    code = as_node_reads(source)
    as_bytes = code.encode("utf-8", "replace")
    excerpts = Excerpts(code)
    observations = []
    for (kind, detail), at in _seen(analysis, reached, deadline, for_bun).items():
        row = as_bytes.count(b"\n", 0, at)
        observations.append(
            Observation(
                kind,
                analysis.path,
                row + 1,
                excerpts[row],
                detail=detail,
                at_import=True,
                called_at_import=True,
                capability=KIND_CAPABILITIES[kind],
            )
        )
    return AtLoad(tuple(observations), reached.is_cut)


def _seen(
    analysis: FileAnalysis, reached: Reached, deadline: Deadline, for_bun: bool
) -> dict[tuple[str, str], int]:
    """The first place of each thing that the code names or does by then: the byte in the file."""
    seen: dict[tuple[str, str], int] = {}
    for key, places in analysis.spots.items():
        if (at := next(filter(reached.runs, places), None)) is not None:
            seen[key] = at
    code_in_texts = dict(reached.texts())
    made = FileAnalysis(analysis.path, "ast")
    for text, at in reached.made.items():
        if text not in code_in_texts:
            check_text(made, text, 0, "", at)
    reads_variables = any(o.kind == KIND_ENV for o in analysis.observations)
    for key, places in made.spots.items():
        if reads_variables or key[0] != KIND_SECRET_VARIABLE:
            seen.setdefault(key, places[0])
    # Code can also be in a text, and that can be encoded, so only now it shows what is in it.
    for text, at in code_in_texts.items():
        inner = analyse_js(_TEXT, text, deadline=deadline, for_bun=for_bun)
        for key, places in inner.spots.items():
            if any(reached.runs(place, text) for place in places):
                seen.setdefault(key, at)
    if not reached.starts:  # a text with a command does nothing then
        seen = {
            (kind, detail): at for (kind, detail), at in seen.items() if kind != KIND_NETWORK_CALL
        }
    for at, called in sorted(reached.connects.items())[:MAX_OBSERVATIONS_PER_KIND]:
        seen.setdefault((KIND_NETWORK_CALL, called), at)
    return seen
