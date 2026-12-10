"""Scan the handmade test fixtures and express@5.2.1 several times; write docs/benchmark.md.

This is a smoke benchmark on a small set of packages the team built itself, not an evaluation:
the fixtures were written by the same people who wrote the rules, so agreement between a
fixture's label and its decision says the rules do what they were written to do, nothing about
how BoomStack does on real packages. The document says so at the top, and every number in it is
measured by this script.

Each target is scanned in-process with the built-in configuration and policy, as
``boomstack scan`` would, so Python start-up is not included. The fixtures are read from local
files and need no network; express@5.2.1 is downloaded from the npm registry and looked up in
OSV on every run, so its time includes the network. Usage, from the repository root::

    python -m tools.benchmark                # writes docs/benchmark.md
    python -m tools.benchmark --offline      # fixtures only, no network
"""

from __future__ import annotations

import argparse
import contextlib
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from boomstack import __version__
from boomstack.config import load_config
from boomstack.policy.engine import load_policy
from boomstack.scan import run_scan
from tests.fixtures.build_fixtures import FIXTURES, build_all

OUTPUT = Path("docs/benchmark.md")
REGISTRY_TARGET = "express@5.2.1"
DEFAULT_RUNS = 5

BENIGN = "benign"
MALICIOUS = "malicious-looking"
HOSTILE = "hostile to the scanner"

# What each target was built to show, from the comments in tests/fixtures/build_fixtures.py.
# Set when the fixture was written, never from a benchmark result.
LABELS: dict[str, tuple[str, str]] = {
    "bs-fixture-benign": (BENIGN, "plain package, no hooks"),
    "bs-fixture-native": (BENIGN, "native addon: binding.gyp runs node-gyp at install"),
    "bs-fixture-install-remote": (
        MALICIOUS,
        "install hooks download and run a script; eval of a base64 payload",
    ),
    "bs-fixture-new-package": (
        MALICIOUS,
        "postinstall posts an environment variable to a reserved address",
    ),
    "bs-fixture-obfuscated": (MALICIOUS, "mangled names, byte-escaped strings, new Function"),
    "expresz": (MALICIOUS, "benign code under a name one edit away from express"),
    "bs-fixture-traversal": (HOSTILE, "archive entry written outside the package folder"),
    "bs-fixture-bomb": (HOSTILE, "archive header that claims a terabyte of data"),
    "bs-fixture-ansi": (HOSTILE, "harmless code with a string that paints a fake ALLOW"),
    REGISTRY_TARGET: (BENIGN, "the real express 5.2.1 from the npm registry"),
}

# Facts about a target that explain a decision which differs from its label. Shown only when it
# does differ, so a later change in the rules cannot leave a stale explanation in the document.
CONTEXT: dict[str, str] = {
    "bs-fixture-ansi": (
        "Its code is harmless and no rule scores terminal control characters inside package "
        "strings. The fixture guards the report rather than the verdict: package text is "
        "escaped before it reaches the terminal (tests/unit/test_terminal_view.py)."
    ),
}


@dataclass(frozen=True, slots=True)
class Row:
    target: str
    label: str
    shows: str
    network: bool
    decisions: tuple[str, ...]  # one per run
    rules: tuple[str, ...]
    bands: tuple[str, ...]
    scores: tuple[float, ...]
    times_ms: tuple[float, ...]

    @property
    def decision(self) -> str:
        return _summary(self.decisions)

    @property
    def rule(self) -> str:
        return _summary(self.rules)

    @property
    def band(self) -> str:
        return _summary(self.bands)


def _summary(values: Sequence[str]) -> str:
    """The value if every run agreed; otherwise each value with its count, so drift is visible."""
    counts = Counter(values)
    if len(counts) == 1:
        return values[0]
    return ", ".join(f"{value} x{count}" for value, count in counts.most_common())


def scan_target(target: str, path: str, runs: int) -> Row:
    config = load_config()
    policy = load_policy()
    decisions, rules, bands, scores, times = [], [], [], [], []
    for _ in range(runs):
        started = time.perf_counter()
        run = run_scan(path, config, policy, "developer")
        times.append((time.perf_counter() - started) * 1000)
        decisions.append(run.evaluation.decision.action)
        rules.append(run.evaluation.decision.rule_id)
        bands.append(run.evaluation.assessment.band)
        # Rounded as the report rounds it before display, so float noise such as
        # 0.4950000000000001 shows as the same two decimals here and in the terminal.
        scores.append(round(run.evaluation.assessment.risk_index, 6))
    label, shows = LABELS[target]
    return Row(
        target,
        label,
        shows,
        network=target == REGISTRY_TARGET,
        decisions=tuple(decisions),
        rules=tuple(rules),
        bands=tuple(bands),
        scores=tuple(scores),
        times_ms=tuple(times),
    )


def run_benchmark(runs: int, *, offline: bool) -> list[Row]:
    rows = []
    with tempfile.TemporaryDirectory(prefix="boomstack-benchmark-") as folder:
        for name, path in build_all(Path(folder)).items():
            rows.append(scan_target(name, str(path), runs))
    if not offline:
        rows.append(scan_target(REGISTRY_TARGET, REGISTRY_TARGET, runs))
    return rows


def _git_commit(output: Path) -> str:
    """The commit measured; changes to the benchmark's own output do not count as uncommitted."""
    git = shutil.which("git")
    if git is None:
        return "unknown"
    pathspec = ["."]
    # An output written outside the repository cannot show up in git status anyway.
    with contextlib.suppress(ValueError):
        pathspec.append(f":(exclude){output.resolve().relative_to(Path.cwd()).as_posix()}")
    try:
        commit = subprocess.run(  # noqa: S603 - fixed arguments, git found on PATH
            [git, "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=True
        ).stdout.strip()
        dirty = subprocess.run(  # noqa: S603 - fixed arguments and a path this script chose
            [git, "status", "--porcelain", "--", *pathspec],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"
    return f"{commit} with uncommitted changes" if dirty else commit


def render(rows: Sequence[Row], runs: int, *, offline: bool, now: datetime, commit: str) -> str:
    policy = load_policy()
    handmade = sum(1 for row in rows if not row.network)
    lines = [
        "# Fixture benchmark",
        "",
        f"> **A small fixture set, not an evaluation.** {handmade} of the {len(rows)} targets are",
        "> harmless packages the team built, most of them imitating malicious patterns, and the",
        "> same team wrote the rules that judge them. Agreement here shows that the rules do what",
        "> they were written to do. It is not a detection rate, precision or false-positive rate,",
        "> and it says nothing about how BoomStack does on real packages. The weights and",
        "> thresholds are uncalibrated placeholders.",
        "",
        "Generated by `python -m tools.benchmark"
        + (" --offline" if offline else "")
        + "`; every number below was measured by that run.",
        "",
        "## Setup",
        "",
        f"- Date: {now.strftime('%Y-%m-%d %H:%M')} UTC",
        f"- BoomStack {__version__}, commit {commit}, policy {policy.version} (built-in),",
        "  developer mode, built-in configuration",
        f"- Python {platform.python_version()} on {platform.platform()}",
        f"- {runs} scans per target, in-process (Python start-up not included); the time is",
        "  the median of those runs, with the fastest and slowest beside it",
        "- Fixtures: read from local `.tgz` files built by `tests/fixtures/build_fixtures.py`;",
        "  no network",
    ]
    if offline:
        lines.append(f"- {REGISTRY_TARGET} was not scanned (`--offline`)")
    else:
        lines.append(
            f"- {REGISTRY_TARGET}: downloaded from registry.npmjs.org and looked up in OSV on"
        )
        lines.append("  every run, so its time includes both network round trips")
    lines += [
        "",
        "## Results",
        "",
        "| Target | Expected label | Built to show | Decision | Rule | Band | Score "
        "| Median ms (min-max) |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for row in rows:
        median = statistics.median(row.times_ms)
        spread = f"{min(row.times_ms):.1f}-{max(row.times_ms):.1f}"
        score = _summary([f"{s:.2f}" for s in row.scores])
        lines.append(
            f"| `{row.target}` | {row.label} | {row.shows} | {row.decision} "
            f"| {row.rule} | {row.band} | {score} | {median:.1f} ({spread}) |"
        )
    lines += ["", "## What the table shows", ""]
    lines += _observations(rows)
    lines += [
        "",
        "## What it does not show",
        "",
        "- Any accuracy figure. Measuring detection needs labelled real packages, malicious and",
        "  benign, that the rules were not written against; that evaluation has not been done.",
        "- Dependencies: only the named package is scanned, never what it depends on.",
        "- Time on large packages: the fixtures are a few files each.",
        "",
    ]
    return "\n".join(lines)


def _observations(rows: Sequence[Row]) -> list[str]:
    """Plain counts by label, computed from the rows, plus every case worth a second look."""
    notes = [
        "A target agrees with its label when a benign one is allowed on every run and any other",
        "is warned or blocked on every run.",
        "",
    ]
    for label, wanted in (
        (BENIGN, "allowed"),
        (MALICIOUS, "warned or blocked"),
        (HOSTILE, "warned or blocked"),
    ):
        group = [r for r in rows if r.label == label]
        if not group:
            continue
        if wanted == "allowed":
            agreeing = [r for r in group if set(r.decisions) == {"allow"}]
        else:
            agreeing = [r for r in group if "allow" not in r.decisions]
        notes.append(f"- {label}: {len(agreeing)} of {len(group)} {wanted}.")
    for row in rows:
        differs = (row.label == BENIGN and set(row.decisions) != {"allow"}) or (
            row.label != BENIGN and "allow" in row.decisions
        )
        if differs:
            note = f"- `{row.target}` is labelled {row.label} but got {row.decision}."
            if row.target in CONTEXT:
                note += f" {CONTEXT[row.target]}"
            notes.append(note)
        if "unknown" in row.bands:
            notes.append(
                f"- `{row.target}` got band unknown: the scan was incomplete, and rule"
                f" {row.rule} decided."
            )
    return notes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS, help="scans per target")
    parser.add_argument("--offline", action="store_true", help=f"skip {REGISTRY_TARGET}")
    parser.add_argument("--out", type=Path, default=OUTPUT, help="Markdown file to write")
    args = parser.parse_args(argv)
    if args.runs < 1:
        parser.error("--runs must be at least 1")
    missing = sorted(set(FIXTURES) - set(LABELS))
    if missing:
        parser.error(f"fixtures without an expected label: {', '.join(missing)}")
    rows = run_benchmark(args.runs, offline=args.offline)
    text = render(
        rows, args.runs, offline=args.offline, now=datetime.now(UTC), commit=_git_commit(args.out)
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(text.encode("utf-8"))  # LF on every OS
    print(text)
    print(f"wrote {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
