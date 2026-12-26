"""The command line of the evaluation; the package says what each step does."""

from __future__ import annotations

import argparse
import json
import platform
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tools.benchmark import _git_commit

from boomstack import __version__
from boomstack.config import load_config

from . import CACHE, FIRST_SCORES, RESULTS, SELECTION
from .fetch import fetch_all
from .measure import Thresholds, calibrate, with_groups
from .report import render
from .scan import scan_all
from .select import DATASET, DATASET_COMMIT, select

OUTPUT = Path("docs/evaluation.md")


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))  # LF on every OS
    print(f"wrote {path}", file=sys.stderr)


def _results() -> list[dict[str, Any]]:
    return [json.loads(line) for line in RESULTS.read_text("utf-8").splitlines()]


def _first_scores() -> dict[str, tuple[float, bool]]:
    return {key: tuple(value) for key, value in json.loads(FIRST_SCORES.read_text("utf-8")).items()}


def _select() -> None:
    lines = (json.dumps(row, sort_keys=True, ensure_ascii=False) for row in select())
    _write(SELECTION, "[\n" + ",\n".join(lines) + "\n]\n")


def _fetch() -> None:
    problems = fetch_all(json.loads(SELECTION.read_text("utf-8")), CACHE)
    for row, problem in problems.items():
        print(f"{row}: {problem}")


def _scan() -> None:
    rows = sorted(with_groups(scan_all(SELECTION, CACHE)), key=lambda row: row["id"])
    _write(RESULTS, "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows))
    print(Counter(row.get("unusable", "scanned") for row in rows))


def _setup() -> str:
    now = datetime.now(UTC)
    return "\n".join(
        [
            f"- Date: {now:%Y-%m-%d} UTC; BoomStack {__version__}, commit {_git_commit(OUTPUT)}",
            f"- Python {platform.python_version()} on {platform.platform()}",
            f"- Malicious packages: [{DATASET}](https://github.com/{DATASET}), commit",
            f"  `{DATASET_COMMIT}`",
            "- Harmless packages: from npm and PyPI, public for 90 days or more and not reported",
            "  as malicious in OSV. Half are widely used and half are drawn from all names",
            "- Left out of every scan: the lookup of known malicious versions, which would",
            "  recognise the samples, and the history in the registry, which removed packages",
            "  no longer have",
        ]
    )


def _report() -> None:
    results = _results()
    thresholds = load_config().risk.thresholds
    harmless = [
        row
        for row in results
        if row["label"] == "harmless" and row["split"] == "calibration" and "unusable" not in row
    ]
    chosen = calibrate(harmless)
    current = Thresholds(thresholds.t1, thresholds.t2)
    _write(OUTPUT, render(results, _first_scores(), current, chosen, _setup()))


def main() -> int:
    steps = {"select": _select, "fetch": _fetch, "scan": _scan, "report": _report}
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("step", choices=steps)
    steps[parser.parse_args().step]()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
