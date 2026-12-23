"""Build ``samples/report-v1.sample.json``: a Block report with every scan section populated.

The harmless ``bs-fixture-install-remote`` package is served from an in-memory registry (no
network), scanned with ``samples/policy.sample.toml`` so one finding is waived by an exception, and
reported at a fixed time. Durations are set to 0 so that only the archive's hashes and size can
differ, and only between zlib builds; a test fails when the report code changes and the sample was
not rebuilt. Usage, from the repository root::

    python -m tests.fixtures.report_sample
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from boomstack.config import load_config
from boomstack.policy.engine import load_policy
from boomstack.report import build_report, dump_report
from boomstack.scan import run_scan
from tests.conftest import REGISTRY, FakeFetcher, StaticAdvisories, packument
from tests.fixtures.build_fixtures import build

SAMPLE_PATH = Path("samples/report-v1.sample.json")
POLICY_PATH = Path("samples/policy.sample.toml")
NAME = "bs-fixture-install-remote"
NOW = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)


def _iso(days_ago: int) -> str:
    return (NOW - timedelta(days=days_ago)).isoformat().replace("+00:00", "Z")


def _registry() -> FakeFetcher:
    data = build(NAME)
    doc = packument(NAME, {"1.0.0": data})
    doc["time"] = {"created": _iso(400), "modified": _iso(400), "1.0.0": _iso(400)}
    doc["maintainers"] = [{"name": "fixture-maintainer"}]
    doc["versions"]["1.0.0"]["_npmUser"] = {"name": "fixture-maintainer"}
    tarball = doc["versions"]["1.0.0"]["dist"]["tarball"]
    return FakeFetcher({f"{REGISTRY}/{NAME}": json.dumps(doc).encode(), tarball: data})


def _zero_durations(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: 0 if k == "duration_ms" else _zero_durations(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_zero_durations(v) for v in value]
    return value


def sample_report() -> dict[str, Any]:
    config = load_config()
    policy = load_policy(POLICY_PATH)
    run = run_scan(
        f"{NAME}@1.0.0",
        config,
        policy,
        "developer",
        fetcher=_registry(),
        advisories=StaticAdvisories(),  # no OSV request: the sample must not depend on the network
        now=NOW,
    )
    return _zero_durations(build_report(run, config, policy))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=SAMPLE_PATH)
    args = parser.parse_args()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(dump_report(sample_report()).encode("utf-8"))  # LF on every OS
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
