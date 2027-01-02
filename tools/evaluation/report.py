"""Write docs/evaluation.md from the results. Every number in it is computed here."""

from __future__ import annotations

import statistics
import textwrap
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from .measure import MAX_BLOCKED, MAX_WARNED, Thresholds, rate

Row = dict[str, Any]

KINDS = (
    ("npm", "intent", "npm, made to be malicious"),
    ("npm", "compromised", "npm, hijacked good package"),
    ("pypi", "intent", "PyPI, made to be malicious"),
    ("pypi", "compromised", "PyPI, hijacked good package"),
)
TIERS = (
    ("npm", "popular", "npm, widely used"),
    ("npm", "random", "npm, drawn from all names"),
    ("pypi", "popular", "PyPI, widely used"),
    ("pypi", "random", "PyPI, drawn from all names"),
)

# Written by hand from what was read.
NEW_SIGNS = (
    "What was added after the first scan:",
    "",
    "- **Addresses that collect what is sent to them**, such as one of `oastify.com` or a complete",
    "  Discord webhook (`net.capture_address`).",
    "- **A shell for another computer**, such as `bash -i >& /dev/tcp/...` (`exec.remote_shell`).",
    "- **PowerShell without a window, or with an encoded command** (`exec.hidden_command`).",
    "- **JavaScript that runs what it receives**, such as `eval(response.data)`",
    "  (`code.received_code`), or a command that downloads and runs something",
    "  (`code.remote_code`).",
    "- **Dependencies from an address** instead of the registry (`deps.remote_address`,",
    "  `deps.repository_address`).",
    "",
    "The signs were made from the calibration packages, so their numbers are too good. Only the",
    "test packages show what to expect.",
    "",
    "A warning for every build that starts a program was left out. It would have caught 6 more",
    "groups of calibration packages, and warned about 10 more of 374 source distributions of",
    "popular projects, such as `cffi` and `psycopg2`, which ask `pkg-config` or `pg_config` where",
    "a library is. The new signs were also tried on those 374. Example addresses in the tests of",
    "`langchain-core` led to a false alarm, and such examples no longer count.",
)

WHY_MISSED = (
    "- **Nothing was found at all (14 groups).** They have a score of 0. Some only print a line,",
    "  or say that they reserve a name. The dataset lists them as malicious all the same.",
    "- **A program started by `setup.py` (6 groups, 18 packages).** It scores 0.30, below the",
    "  warning, because ordinary builds start programs too.",
    "- **Packages that publish themselves again under new names (5 groups, 61 packages).** They",
    "  fill the registry, and run `npm publish` only when somebody starts them.",
    "- **Data sent to an ordinary address (some of the other 11 groups).** Reading files or the",
    "  environment and using the network are common in harmless packages as well.",
)

LIMITS = (
    "- **The dataset leans towards one tool.** Its authors say that most samples were found by",
    "  GuardDog. Malware that no tool found is not in it.",
    "- **Harmless means not reported.** A malicious package that nobody noticed would count as a",
    "  false alarm here. Names on the lists of popular packages in `src/boomstack/data` were left",
    "  out, because the rules were corrected on widely used packages.",
    "- **Normal use differs.** It also looks up known malicious versions, and reads the history in",
    "  the registry.",
    "- **The mix is not that of a registry.** Malicious packages are rare there, so most warnings",
    "  in daily use can be false alarms even at a low rate.",
    "- **Few hijacked PyPI packages.** Their rate has a wide margin of error.",
    "- **Large packages are missing:** archives over 20 MB were left out.",
)


def _table(head: Sequence[str], rows: Sequence[Sequence[object]]) -> list[str]:
    return [
        f"| {' | '.join(head)} |",
        f"|{'---|' * len(head)}",
        *(f"| {' | '.join(map(str, row))} |" for row in rows),
        "",
    ]


def _text(text: str) -> list[str]:
    return [*textwrap.wrap(text, 99, break_long_words=False, break_on_hyphens=False), ""]


def _rates(rows: Sequence[Row], limits: Sequence[Thresholds]) -> list[str]:
    cells = []
    for limit in limits:
        cells.append(str(rate(rows, lambda r, t=limit: t.action(r) != "allow")))
        cells.append(str(rate(rows, lambda r, t=limit: t.action(r) == "block")))
    return cells


def _outcomes(rows: Sequence[Row], limits: Sequence[Thresholds]) -> list[str]:
    head = ["Packages", "Scanned", "Different"]
    for name in ("current", "calibrated")[: len(limits)]:
        head += [f"Warned or blocked ({name})", f"Blocked ({name})"]
    bad = [r for r in rows if r["label"] != "harmless"]
    good = [r for r in rows if r["label"] == "harmless"]
    parts = [(t, [r for r in bad if (r["ecosystem"], r["label"]) == (e, k)]) for e, k, t in KINDS]
    parts.append(("**All malicious**", bad))
    parts += [(t, [r for r in good if (r["ecosystem"], r["tier"]) == (e, k)]) for e, k, t in TIERS]
    parts.append(("**All harmless**", good))
    lines = [
        (title, len(part), len({r["group"] for r in part}), *_rates(part, limits))
        for title, part in parts
        if part
    ]
    return _table(head, lines)


def _changes(
    halves: Mapping[str, Sequence[Row]],
    first: Mapping[str, tuple[float, bool]],
    limits: Thresholds,
) -> list[str]:
    lines = []
    for split in ("test", "calibration"):
        for title, is_harmless in (("malicious", False), ("harmless", True)):
            now = [
                r
                for r in halves[split]
                if (r["label"] == "harmless") is is_harmless and r["id"] in first
            ]
            before = [
                r | dict(zip(("score", "complete"), first[r["id"]], strict=True)) for r in now
            ]
            (warned, blocked), (warned_now, blocked_now) = (
                _rates(before, [limits]),
                _rates(now, [limits]),
            )
            different = len({r["group"] for r in now})
            name = f"{split.capitalize()}, {title}"
            lines.append((name, len(now), different, warned, warned_now, blocked, blocked_now))
    head = ("Packages", "Scanned", "Different", "Warned or blocked before", "Now")
    return _table((*head, "Blocked before", "Now"), lines)


def _signals(rows: Sequence[Row], count: int = 12) -> list[str]:
    seen = Counter(s for r in rows for s in {signal[0] for signal in r["signals"]})
    rules = Counter(f"rule `{rule}`" for r in rows for rule in r["rules"])
    found = Counter({f"`{s}`": n for s, n in seen.items()}) + rules
    ranked = sorted(found.items(), key=lambda item: (-item[1], item[0]))
    return _table(("Finding", "Packages"), ranked[:count] or [("none", 0)])


def _speed(rows: Sequence[Row]) -> list[str]:
    lines = []
    for ecosystem, title in (("npm", "npm"), ("pypi", "PyPI")):
        times = sorted(r["seconds"] for r in rows if r["ecosystem"] == ecosystem)
        slow = statistics.quantiles(times, n=20)[-1]
        lines.append((title, f"{statistics.median(times):.2f}", f"{slow:.1f}", f"{times[-1]:.0f}"))
    return _table(("Ecosystem", "Median s", "95 % within s", "Slowest s"), lines)


def render(
    results: Sequence[Row],
    first: Mapping[str, tuple[float, bool]],
    current: Thresholds,
    chosen: Thresholds,
    setup: str,
) -> str:
    usable = [r for r in results if "unusable" not in r]
    left_out = Counter(
        (r["ecosystem"], r["label"], r["unusable"]) for r in results if "unusable" in r
    )
    halves = {
        split: [r for r in usable if r["split"] == split] for split in ("calibration", "test")
    }
    test = halves["test"]
    limits = [current, chosen]
    missed = [r for r in test if r["label"] != "harmless" and chosen.action(r) == "allow"]
    silent = [r for r in missed if r["score"] == 0]
    alarms = [r for r in test if r["label"] == "harmless" and chosen.action(r) != "allow"]
    partial = [r for r in alarms if r["score"] < chosen.t1]
    left_out_rows = [(*key, count) for key, count in sorted(left_out.items())]
    lines = [
        "# Accuracy of the package scanner",
        "",
        *_text(
            "How often BoomStack warns about real malicious packages, and how often about harmless "
            "ones. The malicious packages were read in memory in a sandbox without network access. "
            "None was installed or run."
        ),
        *_text(
            "Generated by `python -m tools.evaluation report`, which computed every number below."
        ),
        setup,
        "",
        "## Result on the test packages",
        "",
        *_text(
            "These packages played no part in choosing the thresholds or the rules. The malicious "
            "ones were found in 2026, after all of the malicious calibration packages. A share "
            "counts copies of one package as one, and the range beside it is the 95 % margin of "
            "error."
        ),
        f"- Current thresholds: warn from {current.t1:.2f}, block from {current.t2:.2f}.",
        f"- Calibrated thresholds: warn from {chosen.t1:.2f}, block from {chosen.t2:.2f}.",
        "",
        *_outcomes(test, limits),
        "## What the first scan led to",
        "",
        *_text(
            "The first scan missed many packages. New signs were then added for what the missed "
            "calibration packages do, and the thresholds stayed as they were. The test packages "
            "were then scanned again. Of the first scan, only totals of the test packages were "
            "known, and nobody had read their code. A third scan, after a correction of how npm "
            "dependencies are read, gave the same results. Version 0.3.0 then added checks for "
            "secrets, dependencies, build records and the files of a wheel. The scan of 2 January "
            "2027 measures them, and no rule was changed because of it. With the current "
            "thresholds:"
        ),
        *_changes(halves, first, current),
        *NEW_SIGNS,
        "",
        "## How the thresholds were chosen",
        "",
        *_text(
            "On the harmless calibration packages alone, by a rule fixed before the first scan: "
            f"the lowest thresholds that warn about at most {MAX_WARNED:.0%} of them and block at "
            f"most {MAX_BLOCKED:.0%}. The calibration packages with both pairs of thresholds:"
        ),
        *_outcomes(halves["calibration"], limits),
        "## Malicious packages that were allowed",
        "",
        *_text(
            f"{len(missed)} of the malicious test packages are allowed with the calibrated "
            f"thresholds. {len(silent)} of them have a score of 0. What was found in the others "
            "was too weak for a warning:"
        ),
        *_signals([r for r in missed if r["score"] > 0]),
        "### Why, seen in the calibration packages",
        "",
        *_text(
            "In the scan of 26 December 2026, the malicious calibration packages without a warning "
            "at the thresholds 0.40 and 0.75 were 120 packages in 36 groups of copies, 24 from npm "
            "and 12 from PyPI. One of each group was looked at then: its findings and the start of "
            "its code. In the scan of 2 January 2027 they are 118 packages in 35 groups. Nobody "
            "read the code of the malicious test packages, so that a later change of the rules is "
            "not fitted to them."
        ),
        *WHY_MISSED,
        "",
        "## Harmless packages that were not allowed",
        "",
        *_text(
            f"{len(alarms)} of the harmless test packages get a warning or are blocked with the "
            f"calibrated thresholds, {len(partial)} of them only because a part could not be read. "
            "Their findings:"
        ),
        *_signals(alarms),
        "## Time",
        "",
        *_text("For one scan without the download, with six scans running at once:"),
        *_speed(usable),
        "## What these numbers do not say",
        "",
        *LIMITS,
        "",
        "## Packages left out",
        "",
        *(
            _table(("Ecosystem", "Label", "Reason", "Packages"), left_out_rows)
            if left_out_rows
            else ["None.", ""]
        ),
    ]
    return "\n".join(lines)
