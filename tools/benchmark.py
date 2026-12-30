"""Scan the handmade test packages several times, for npm, Bun and pip; write docs/benchmark.md.

This is a smoke benchmark on a small set of packages the team built itself, not an evaluation:
the fixtures were written by the same people who wrote the rules, so agreement between a
fixture's label and its decision says the rules do what they were written to do, nothing about
how BoomStack does on real packages. The document says so at the top, and every number in it is
measured by this script.

Each target is scanned in-process with the built-in configuration and policy, as
``boomstack scan`` would, so Python start-up is not included. The fixtures are read from local
files or from a made-up index in memory and need no network. One real package for each package
manager is downloaded and looked up in OSV on every run, so its time includes the network.
Usage, from the repository root::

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
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from boomstack import __version__
from boomstack.config import load_config
from boomstack.policy.engine import load_policy
from boomstack.scan import run_scan
from tests.conftest import StaticAdvisories
from tests.fixtures import python_packages
from tests.fixtures.build_fixtures import FIXTURES, build_all
from tests.fixtures.served_packages import NAME, NOW, SERVED

OUTPUT = Path("docs/benchmark.md")
MANAGERS = {"npm": "npm", "bun": "Bun", "pip": "pip"}
REGISTRY_TARGETS = {"npm": "express@5.2.1", "bun": "express@5.2.1", "pip": "requests==2.34.2"}
DEFAULT_RUNS = 5

BENIGN = "benign"
MALICIOUS = "malicious-looking"
HOSTILE = "hostile to the scanner"

# What each target was built to show. The label goes by what the package imitates, never by a
# benchmark result: a pattern that ordinary packages have as well is benign.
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
    "bs-fixture-shell-install": (
        MALICIOUS,
        "a shell script at install reads a login and a token and uploads them",
    ),
    "bs-fixture-steals-logins": (MALICIOUS, "postinstall sends saved logins away"),
    "bs-fixture-sends-variables": (
        MALICIOUS,
        "sends every environment variable as soon as it is loaded",
    ),
    "bs-fixture-spread": (MALICIOUS, "postinstall sends logins away, split over two files"),
    "bs-fixture-collects-tokens": (MALICIOUS, "a function that sends the tokens of three services"),
    "bs-fixture-persists": (
        MALICIOUS,
        "postinstall writes a download to .bashrc and to the settings of an AI assistant",
    ),
    "bs-fixture-uses-a-token": (BENIGN, "command-line tool that sends its token to its service"),
    "bs-fixture-large-file": (BENIGN, "a table too large for a syntax tree"),
    "bs-fixture-runs-answers": (MALICIOUS, "runs what another computer answers"),
    "bs-fixture-dependencies": (
        MALICIOUS,
        "dependencies from an address and a repository, and one that imitates chalk",
    ),
    "bs-fixture-lockfile": (MALICIOUS, "its lockfile installs another package than it asks for"),
    "bs-fixture-two-manifests": (MALICIOUS, "two package.json files that do not agree"),
    "bs-fixture-bun": (MALICIOUS, "postinstall in TypeScript sends passwords kept by Bun away"),
    # Wheels
    "plain": (BENIGN, "plain wheel"),
    "downloads-on-import": (MALICIOUS, "downloads code and runs it when it is imported"),
    "hides-a-name": (MALICIOUS, "puts the name of os.system together from pieces"),
    "hides-a-payload": (MALICIOUS, "runs a base64 payload"),
    "hides-text": (BENIGN, "a text written in escape codes, which nothing runs"),
    "names-at-run-time": (BENIGN, "calls a function whose name it is given"),
    "starts-with-python": (BENIGN, "a .pth file that runs harmless code when Python starts"),
    "hides-at-start": (MALICIOUS, "a .pth file that runs a base64 payload"),
    "downloads-at-start": (MALICIOUS, "a .pth file that downloads code and runs it"),
    "unreadable-at-start": (MALICIOUS, "a .pth file that loads compiled code without its source"),
    "native-at-start": (MALICIOUS, "a .pth file that loads machine code"),
    "replaces-a-command": (MALICIOUS, "brings a command named pip"),
    "replaces-a-module": (MALICIOUS, "brings a module named requests"),
    "hidden-stream": (HOSTILE, "a file that Windows attaches to another, out of sight"),
    "loaded-by-pytest": (BENIGN, "a plugin for pytest"),
    "compiled-only": (MALICIOUS, "imports compiled code without its source"),
    "compiled-instead": (MALICIOUS, "compiled code that Python runs instead of the source"),
    "compiled-copy": (BENIGN, "a compiled copy that Python checks against the source"),
    "modules-in-a-zip": (MALICIOUS, "imports a module from an archive with another extension"),
    "document-in-a-zip": (BENIGN, "a document, which is also a zip archive"),
    "loads-a-pickle": (MALICIOUS, "loads a stored object that calls a function"),
    "loads-its-own-pickle": (BENIGN, "loads a stored object of a class of its own"),
    "other-language": (BENIGN, "a command written for the shell"),
    "odd-encoding": (HOSTILE, "code in a comment, in an encoding that makes it run"),
    "broken": (BENIGN, "a file with a syntax error"),
    "sends-to-a-collector": (MALICIOUS, "sends data to an address made for catching requests"),
    "sends-variables-on-import": (MALICIOUS, "sends every environment variable when imported"),
    "reads-logins-when-called": (MALICIOUS, "a function that sends the login of PyPI away"),
    "uses-a-token": (BENIGN, "a function that sends its token to its service"),
    "capabilities": (BENIGN, "one use of each ordinary capability, in one file"),
    "needs-elsewhere": (MALICIOUS, "requirements from an address and a repository"),
    "needs-an-imitation": (MALICIOUS, "a requirement one letter away from requests"),
    "two-versions": (MALICIOUS, "metadata that names two versions"),
    "changed-after-the-build": (MALICIOUS, "files changed, added and removed after the build"),
    # Source distributions
    "plain-source": (BENIGN, "plain source distribution"),
    "downloads-in-setup": (MALICIOUS, "setup.py downloads a script and runs it in one command"),
    "fetches-in-setup": (MALICIOUS, "setup.py downloads a script and runs it as a second step"),
    "hides-in-setup": (MALICIOUS, "setup.py runs a base64 payload"),
    "sends-in-setup": (MALICIOUS, "setup.py sends an environment variable away"),
    "steals-logins-in-setup": (MALICIOUS, "setup.py sends saved logins away"),
    "persists-in-setup": (
        MALICIOUS,
        "setup.py writes a download to .bashrc and to the settings of an AI assistant",
    ),
    "opens-a-shell-in-setup": (MALICIOUS, "setup.py gives another computer a shell"),
    "hides-a-command-in-setup": (MALICIOUS, "setup.py starts a program in a hidden window"),
    "starts-programs-in-setup": (BENIGN, "setup.py starts a program"),
    "unreadable-in-setup": (MALICIOUS, "setup.py imports compiled code without its source"),
    "native-in-setup": (BENIGN, "setup.py imports a compiled extension"),
    "needs-a-download": (MALICIOUS, "building it installs something from an address"),
    "unread-settings": (HOSTILE, "a pyproject.toml that cannot be read"),
    "names-a-startup-file": (MALICIOUS, "setup.py writes a .pth file"),
    "built-by-another-tool": (BENIGN, "built with Meson"),
    "fetches-in-another-tool": (MALICIOUS, "a script of the build downloads a program and runs it"),
    "downloads-in-another-tool": (MALICIOUS, "the build downloads a script and runs it"),
    "brings-a-repository": (MALICIOUS, "settings of a repository that name a command"),
    "start-file-elsewhere": (BENIGN, "a .pth file among the test data"),
    # Compared with what the index says
    "index-hides-a-dependency": (MALICIOUS, "the index names a dependency that the file does not"),
    "index-names-another-script": (MALICIOUS, "the index names an install script of its own"),
    "index-names-another-command": (MALICIOUS, "the index names a command npm, the file none"),
    "adds-a-dependency": (BENIGN, "a small update with a new dependency"),
    "loses-its-build-record": (BENIGN, "an update without the build record of the one before"),
    "index-has-other-metadata": (MALICIOUS, "the metadata of the index is not that of the file"),
    "adds-a-requirement": (BENIGN, "a small update with a new requirement"),
    "version-loses-its-build-record": (
        BENIGN,
        "an update without the build record of the one before",
    ),
    "file-has-no-build-record": (BENIGN, "a file added later, without a build record"),
    "express@5.2.1": (BENIGN, "the real express 5.2.1 from the npm registry"),
    "requests==2.34.2": (BENIGN, "the real requests 2.34.2 from PyPI"),
}

# Facts about a target that explain a decision which differs from its label. Shown only when it
# does differ, so a later change in the rules cannot leave a stale explanation in the document.
CONTEXT: dict[str, str] = {
    "bs-fixture-ansi": (
        "Its code is harmless and no rule scores terminal control characters inside package "
        "strings. The fixture guards the report rather than the verdict: package text is "
        "escaped before it reaches the terminal (tests/unit/test_terminal_view.py)."
    ),
    "bs-fixture-sends-variables": (
        "Code that runs when a package is loaded is only told apart from other code in Python, so "
        "this counts like a function that nobody calls. The report names it."
    ),
    "bs-fixture-collects-tokens": (
        "It runs only if something calls it, and large tools name the tokens of several services "
        "as well. The report names it."
    ),
    "bs-fixture-lockfile": "Bun does not read the lockfile of a package, so nothing is replaced.",
    "native-at-start": (
        "Machine code is not analysed, and packages with parts in C are common. The report says so."
    ),
    "reads-logins-when-called": (
        "It runs only if something calls it, and tools for uploads read the same file. The report "
        "names it."
    ),
    "needs-an-imitation": (
        "Many honest names are one letter apart, so a requirement with such a name is only "
        "mentioned. It is scanned as well when it is installed."
    ),
    "index-names-another-command": (
        "A command alone runs nothing during the installation. The report names it."
    ),
}


@dataclass(frozen=True, slots=True)
class Row:
    manager: str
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


def scan_target(
    manager: str, target: str, path: str, runs: int, options: Callable[[], dict] = dict
) -> Row:
    """``options`` gives what each run needs besides, such as an index of its own."""
    config = load_config()
    policy = load_policy()
    decisions, rules, bands, scores, times = [], [], [], [], []
    for _ in range(runs):
        given = {"package_manager": manager, "python": python_packages.TARGET, **options()}
        started = time.perf_counter()
        run = run_scan(path, config, policy, "developer", **given)
        times.append((time.perf_counter() - started) * 1000)
        decisions.append(run.evaluation.decision.action)
        rules.append(run.evaluation.decision.rule_id)
        bands.append(run.evaluation.assessment.band)
        # Rounded as the report rounds it before display, so float noise such as
        # 0.4950000000000001 shows as the same two decimals here and in the terminal.
        scores.append(round(run.evaluation.assessment.risk_index, 6))
    label, shows = LABELS[target]
    return Row(
        manager,
        target,
        label,
        shows,
        network=target in REGISTRY_TARGETS.values(),
        decisions=tuple(decisions),
        rules=tuple(rules),
        bands=tuple(bands),
        scores=tuple(scores),
        times_ms=tuple(times),
    )


def run_benchmark(runs: int, *, offline: bool) -> list[Row]:
    rows = []
    with tempfile.TemporaryDirectory(prefix="boomstack-benchmark-") as folder:
        built = build_all(Path(folder))
        for manager in ("npm", "bun"):
            rows += [scan_target(manager, name, str(path), runs) for name, path in built.items()]
        for name, (file, data) in python_packages.FIXTURES.items():
            path = Path(folder) / file
            path.write_bytes(data)
            rows.append(scan_target("pip", name, str(path), runs))
    for name, (manager, index) in SERVED.items():

        def options(index: Callable = index) -> dict:
            return {"fetcher": index(), "advisories": StaticAdvisories(), "now": NOW}

        rows.append(scan_target(manager, name, NAME, runs, options))
    if not offline:
        rows += [scan_target(m, target, target, runs) for m, target in REGISTRY_TARGETS.items()]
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
    handmade = len({row.target for row in rows if not row.network})
    everything = len({row.target for row in rows})
    lines = [
        "# Fixture benchmark",
        "",
        f"> **A small fixture set, not an evaluation.** {handmade} of the {everything} targets are",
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
        "- Fixtures: read from local files or from a made-up index in memory, built by the",
        "  modules in `tests/fixtures/`; no network. npm and Bun are given the same packages",
        "- pip: as for Python 3.12 on Windows",
    ]
    real = " and ".join(dict.fromkeys(REGISTRY_TARGETS.values()))
    if offline:
        lines.append(f"- {real} were not scanned (`--offline`)")
    else:
        lines.append(f"- {real}: downloaded from the registry and looked up")
        lines.append("  in OSV on every run, so their times include the network")
    lines += [
        "",
        "A target agrees with its label when a benign one is allowed on every run and any other",
        "is warned or blocked on every run.",
    ]
    for manager, name in MANAGERS.items():
        if own := [row for row in rows if row.manager == manager]:
            lines += ["", f"## {name}", "", *_table(own), "", *_observations(own)]
    lines += [
        "",
        "## What it does not show",
        "",
        "- Any accuracy figure. Measuring detection needs labelled real packages, malicious and",
        "  benign, that the rules were not written against: see evaluation.md.",
        "- Dependencies: only the named package is scanned here, never what it depends on.",
        "- Time on large packages: the fixtures are a few files each.",
        "",
    ]
    return "\n".join(lines)


def _table(rows: Sequence[Row]) -> list[str]:
    lines = [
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
    return lines


def _observations(rows: Sequence[Row]) -> list[str]:
    """Plain counts by label, computed from the rows, plus every case worth a second look."""
    notes = []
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
    parser.add_argument("--offline", action="store_true", help="skip the real packages")
    parser.add_argument("--out", type=Path, default=OUTPUT, help="Markdown file to write")
    args = parser.parse_args(argv)
    if args.runs < 1:
        parser.error("--runs must be at least 1")
    missing = sorted({*FIXTURES, *python_packages.FIXTURES, *SERVED} - set(LABELS))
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
