"""Harmless packages together with what an index says about them.

Some signs only show when the two are compared, or against an earlier version. ``SERVED`` has one
package for each of them, served by a made-up index in memory. No test asks a real one.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import NamedTuple

from tests.conftest import REGISTRY, FakeFetcher, serve, serve_pypi

from .build_fixtures import Member, make_tgz
from .python_packages import METADATA, WHEEL, WHEEL_NAME, wheel

NAME = "demo"
NOW = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
_EARLIER = "2026-01-01T00:00:00.000000Z"
_LATER = "2026-02-01T00:00:00.000000Z"
_NPM_RECORD = {"attestations": {"provenance": {"predicateType": "https://slsa.dev/provenance/v1"}}}
_PYPI_RECORD = "https://pypi.org/integrity/demo/provenance"


class Served(NamedTuple):
    package_manager: str
    index: Callable[[], FakeFetcher]


def _package(version: str = "1.0.0", **fields: object) -> bytes:
    document = {"name": NAME, "version": version, **fields}
    return make_tgz([Member("package/package.json", json.dumps(document).encode())])


def _npm(releases: dict[str, bytes], entries: dict[str, dict]) -> FakeFetcher:
    """``entries`` replaces fields of what the index says about a version. The last one is new."""
    fetcher = serve(NAME, releases)
    address = f"{REGISTRY}/{NAME}"
    document = json.loads(fetcher.responses[address])
    document["time"] = dict(zip(releases, (_EARLIER, _LATER), strict=False))
    for version, fields in entries.items():
        entry = document["versions"][version]
        dist = {**entry["dist"], **fields.get("dist", {})}
        entry.update({**fields, "dist": dist})
    fetcher.responses[address] = json.dumps(document).encode()
    return fetcher


def _npm_differs(**fields: object) -> Callable[[], FakeFetcher]:
    return lambda: _npm({"1.0.0": _package()}, {"1.0.0": fields})


def _new_dependency() -> FakeFetcher:
    now = _package("1.0.1", dependencies={"bs-fixture-something-new": "^1.0.0"})
    return _npm({"1.0.0": _package(), "1.0.1": now}, {})


def _npm_without_a_record() -> FakeFetcher:
    releases = {"1.0.0": _package(), "1.0.1": _package("1.0.1")}
    return _npm(releases, {"1.0.0": {"dist": _NPM_RECORD}})


def _pypi(now: bytes, before: dict[str, object], later: dict[str, object]) -> FakeFetcher:
    names = [WHEEL_NAME, WHEEL_NAME.replace("1.0", "1.0.1")]
    each = {
        names[0]: {"upload-time": _EARLIER, **before},
        names[1]: {"upload-time": _LATER, **later},
    }
    return serve_pypi(NAME, dict(zip(names, (WHEEL, now), strict=True)), each=each)


def _next_wheel(more: str = "") -> bytes:
    return wheel(METADATA.replace("1.0\n", "1.0.1\n") + more, version="1.0.1")


def _new_requirement() -> FakeFetcher:
    return _pypi(_next_wheel("Requires-Dist: bs-fixture-something-new\n"), {}, {})


def _pypi_without_a_record() -> FakeFetcher:
    return _pypi(_next_wheel(), {"provenance": _PYPI_RECORD}, {"provenance": None})


def _file_without_a_record() -> FakeFetcher:
    """The version has a record for its source distribution, and none for the wheel added later."""
    source = "demo-1.0.tar.gz"
    each = {
        source: {"upload-time": _EARLIER, "provenance": _PYPI_RECORD},
        WHEEL_NAME: {"upload-time": _LATER, "provenance": None},
    }
    return serve_pypi(NAME, {source: b"", WHEEL_NAME: WHEEL}, each=each)


def _other_metadata() -> FakeFetcher:
    return serve_pypi(NAME, {WHEEL_NAME: WHEEL}, **{"core-metadata": {"sha256": "0" * 64}})


SERVED: dict[str, Served] = {
    "index-hides-a-dependency": Served("npm", _npm_differs(dependencies={"hidden": "^1.0.0"})),
    "index-names-another-script": Served(
        "npm", _npm_differs(scripts={"postinstall": "echo harmless"})
    ),
    "index-names-another-command": Served("npm", _npm_differs(bin={"npm": "cli.js"})),
    "adds-a-dependency": Served("npm", _new_dependency),
    "loses-its-build-record": Served("npm", _npm_without_a_record),
    "index-has-other-metadata": Served("pip", _other_metadata),
    "adds-a-requirement": Served("pip", _new_requirement),
    "version-loses-its-build-record": Served("pip", _pypi_without_a_record),
    "file-has-no-build-record": Served("pip", _file_without_a_record),
}
