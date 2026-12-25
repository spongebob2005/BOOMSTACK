"""Regenerate src/boomstack/data/popular_pypi.txt, the names the typosquat check compares against.

Method: the most downloaded projects of the last full month, from the public ClickPy dataset
(https://clickpy.clickhouse.com/, made from PyPI's own download records), plus every widely used
project whose name could be mistaken for one of them, such as "cattrs" for "attrs". Unlisted, each
of those would be reported as a look-alike. Each added name can sit close to others, so this is
repeated until there are no new ones. The names are written sorted by downloads, with the month
and the thresholds in the header. BoomStack never fetches this list at scan time.

Usage (needs network; run from the repository root)::

    python -m tools.build_popular_pypi
"""

from __future__ import annotations

import datetime as dt
import sys
from collections.abc import Mapping
from pathlib import Path

import requests

from boomstack.ecosystems.pypi.spec import canonical_name, is_valid_name
from boomstack.plugins.builtin.typosquat import find_lookalike

OUTPUT = Path(__file__).resolve().parents[1] / "src" / "boomstack" / "data" / "popular_pypi.txt"
API = "https://sql-clickhouse.clickhouse.com/"
QUERY = """
    SELECT project, sum(count) AS downloads
    FROM pypi.pypi_downloads_per_month
    WHERE month = {month:Date}
    GROUP BY project
    HAVING downloads >= {least:UInt64}
    ORDER BY downloads DESC, project
    LIMIT {rows:UInt32}
"""
TOP = 500
# A name that imitates another one does not come near this, and the npm list uses it as well.
MIN_MONTHLY_DOWNLOADS = 1_000_000
MAX_ROWS = 10_000  # the server's limit for one answer


def last_month(today: dt.date) -> dt.date:
    return (today.replace(day=1) - dt.timedelta(days=1)).replace(day=1)


def downloads(month: dt.date) -> dict[str, int]:
    settings = {
        "user": "demo",  # public and read-only
        "default_format": "JSON",
        "param_month": month.isoformat(),
        "param_least": MIN_MONTHLY_DOWNLOADS,
        "param_rows": MAX_ROWS,
    }
    response = requests.post(API, params=settings, data=QUERY.encode("utf-8"), timeout=60)
    response.raise_for_status()
    rows = response.json()["data"]
    # A partial list is worse than none: a project that is missing from it can itself be reported
    # as a look-alike.
    if not TOP <= len(rows) < MAX_ROWS:
        raise SystemExit(f"{len(rows)} projects for {month}: not a full month of downloads")
    return {
        canonical_name(row["project"]): int(row["downloads"])
        for row in rows
        if is_valid_name(row["project"])
    }


def select(counts: Mapping[str, int], top: int) -> list[str]:
    """The ``top`` names, and the others that would be taken for a look-alike of a listed one."""
    by_downloads = sorted(counts, key=lambda name: (-counts[name], name))
    kept, others = by_downloads[:top], by_downloads[top:]
    new = kept
    while new:
        new = [name for name in others if find_lookalike(name, new)]
        kept = kept + new
        others = [name for name in others if name not in new]
    return sorted(kept, key=lambda name: (-counts[name], name))


def main() -> int:
    month = last_month(dt.datetime.now(dt.UTC).date())
    names = select(downloads(month), TOP)
    header = [
        "# Popular PyPI project names for the typosquat check, most downloaded first.",
        f"# Generated {dt.datetime.now(dt.UTC).date()} by tools/build_popular_pypi.py: the {TOP}",
        f"# most downloaded projects of {month:%Y-%m}, and {len(names) - TOP} with a similar name",
        f"# and at least {MIN_MONTHLY_DOWNLOADS:,} downloads, according to the public ClickPy",
        "# dataset (https://clickpy.clickhouse.com/). Regenerate; do not edit by hand.",
    ]
    OUTPUT.write_text("\n".join(header + names) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {len(names)} names to {OUTPUT}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
