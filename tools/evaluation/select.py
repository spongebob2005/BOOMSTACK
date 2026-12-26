"""Choose the packages: which ones, from where, and which half of the evaluation they belong to.

The choice is random but repeatable, and is made from names, dates and sizes alone, before anything
is scanned. Malicious packages found before 2026 are for calibration, those found in 2026 are for
the final test, so that the test is about packages newer than the ones the thresholds were set on.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from typing import Any
from urllib.parse import quote

import requests
from packaging.tags import sys_tags
from packaging.utils import canonicalize_name, parse_wheel_filename

SEED = "boomstack-2026-12-26"
DATASET = "DataDog/malicious-software-packages-dataset"
DATASET_COMMIT = "c8768edd47d395b07d04abf00476b2850aabe661"
TEST_FROM = "2026-01-01"
MAX_BYTES = 20 * 1024 * 1024  # one archive as downloaded; the same for both labels
MIN_AGE = timedelta(days=90)  # a harmless package was public this long without being reported

# How many packages per ecosystem, kind and half.
MALICIOUS = {
    ("npm", "intent", "calibration"): 300,
    ("npm", "intent", "test"): 300,
    ("npm", "compromised", "calibration"): 75,
    ("npm", "compromised", "test"): 100,
    ("pypi", "intent", "calibration"): 250,
    ("pypi", "intent", "test"): 200,
    ("pypi", "compromised", "test"): 17,
}
HARMLESS = {"popular": 300, "random": 300}  # per ecosystem, split evenly between the halves

_FOLDERS = {"intent": "malicious_intent", "compromised": "compromised_lib"}
_DATE_RE = re.compile(r"(20\d\d-\d\d-\d\d)")
_HEADERS = {"User-Agent": "package-evaluation"}

Row = dict[str, Any]


def _draw(names: Iterable[str], count: int) -> list[str]:
    """A random choice that stays the same for a name, whatever else is in the list."""
    return sorted(names, key=lambda n: hashlib.sha256(f"{SEED}/{n}".encode()).digest())[:count]


def _get(url: str, **headers: str) -> requests.Response:
    response = requests.get(url, headers=_HEADERS | headers, timeout=60)
    response.raise_for_status()
    return response


def _in_parallel(work: Callable[[str], Row | None], names: Iterable[str]) -> Iterator[Row | None]:
    def attempt(name: str) -> Row | None:
        try:
            return work(name)
        except (requests.RequestException, KeyError, ValueError):
            return None  # removed, or without a file that can be used

    with ThreadPoolExecutor(12) as pool:
        yield from pool.map(attempt, names)


def _known_names(resource: str) -> set[str]:
    lines = files("boomstack").joinpath("data", resource).read_text("utf-8").splitlines()
    return {line.strip() for line in lines if line.strip() and not line.startswith("#")}


# Malicious packages


def _tree(sha: str, *, recursive: bool = False) -> list[Row]:
    query = "?recursive=1" if recursive else ""
    answer = _get(f"https://api.github.com/repos/{DATASET}/git/trees/{sha}{query}").json()
    if answer["truncated"]:
        raise RuntimeError("the list of samples is incomplete")
    return answer["tree"]


def _child(sha: str, name: str) -> str:
    return next(entry["sha"] for entry in _tree(sha) if entry["path"] == name)


def samples_in(entries: Iterable[Row], ecosystem: str, kind: str) -> Iterator[Row]:
    for entry in entries:
        path = entry["path"]
        date = _DATE_RE.search(path.rsplit("/", 1)[-1])
        if not path.endswith(".zip") or date is None:
            continue
        folder, *middle, _file = path.split("/")
        # The dataset writes the slash of an npm scope as a second "@".
        name = "/".join(folder.rsplit("@", 1)) if folder.count("@") == 2 else folder
        yield {
            "ecosystem": ecosystem,
            "label": kind,
            "name": name,
            "version": middle[0] if middle else "",
            "date": date[1],
            "size": entry["size"],
            "git_sha": entry["sha"],
            "url": f"https://raw.githubusercontent.com/{DATASET}/{DATASET_COMMIT}/samples/"
            f"{ecosystem}/{_FOLDERS[kind]}/{quote(path)}",
        }


def choose_samples(samples: list[Row], wanted: dict[str, int]) -> list[Row]:
    """One version of each name, and no name in the test that was known before."""
    earlier = {s["name"] for s in samples if s["date"] < TEST_FROM}
    chosen = []
    for split, count in wanted.items():
        by_name: dict[str, list[Row]] = {}
        for sample in samples:
            in_test = sample["date"] >= TEST_FROM
            usable = sample["size"] <= MAX_BYTES and in_test == (split == "test")
            if usable and not (in_test and sample["name"] in earlier):
                by_name.setdefault(sample["name"], []).append(sample)
        for name in _draw(by_name, count):
            versions = {sample["git_sha"]: sample for sample in by_name[name]}
            chosen.append(versions[_draw(versions, 1)[0]] | {"split": split})
    return chosen


def select_malicious() -> list[Row]:
    root = _child(DATASET_COMMIT, "samples")
    chosen = []
    for ecosystem in ("npm", "pypi"):
        folder = _child(root, ecosystem)
        for kind, name in _FOLDERS.items():
            entries = _tree(_child(folder, name), recursive=True)
            wanted = {s: n for (e, k, s), n in MALICIOUS.items() if (e, k) == (ecosystem, kind)}
            chosen += choose_samples([*samples_in(entries, ecosystem, kind)], wanted)
    return chosen


# Harmless packages


def _npm_file(name: str, member: str) -> str:
    latest = _get(f"https://registry.npmjs.org/{name}/latest").json()
    archive = io.BytesIO(_get(latest["dist"]["tarball"]).content)
    with tarfile.open(fileobj=archive) as tar:
        return tar.extractfile(member).read().decode("utf-8")


def _npm_release(name: str) -> Row | None:
    found = _get(
        f"https://registry.npmjs.org/{quote(name, safe='@')}",
        Accept="application/vnd.npm.install-v1+json",
    ).json()
    version = found["dist-tags"]["latest"]
    if datetime.fromisoformat(found["modified"]) > datetime.now(UTC) - MIN_AGE:
        return None
    if version.endswith("-security"):  # npm's own placeholder for a malicious package it removed
        return None
    dist = found["versions"][version]["dist"]
    return {
        "ecosystem": "npm",
        "name": name,
        "version": version,
        "url": dist["tarball"],
        "integrity": dist.get("integrity") or "",
        "shasum": dist["shasum"],
    }


def best_file(urls: list[Row], tags: list[Any]) -> Row | None:
    """The wheel that fits this Python best, as BoomStack itself picks it, else the source."""
    wheels = []
    for entry in urls:
        if entry["packagetype"] == "bdist_wheel" and not entry["yanked"]:
            fits = [tags.index(t) for t in parse_wheel_filename(entry["filename"])[3] if t in tags]
            if fits:
                wheels.append((min(fits), entry["filename"], entry))
    if wheels:
        return min(wheels, key=lambda item: item[:2])[2]
    sources = [u for u in urls if u["packagetype"] == "sdist" and not u["yanked"]]
    return next((u for u in sources if u["filename"].endswith(".tar.gz")), None)


def _pypi_release(name: str) -> Row | None:
    found = _get(f"https://pypi.org/pypi/{quote(name)}/json").json()
    file = best_file(found["urls"], [*sys_tags()])
    if file is None or file["size"] > MAX_BYTES:
        return None
    if datetime.fromisoformat(file["upload_time_iso_8601"]) > datetime.now(UTC) - MIN_AGE:
        return None
    return {
        "ecosystem": "pypi",
        "name": canonicalize_name(name),
        "version": found["info"]["version"],
        "size": file["size"],
        "url": file["url"],
        "sha256": file["digests"]["sha256"],
    }


def _reported(rows: list[Row]) -> set[str]:
    """The names that OSV lists as malicious in any version."""
    names = set()
    for start in range(0, len(rows), 500):
        part = rows[start : start + 500]
        kind = {"npm": "npm", "pypi": "PyPI"}
        queries = [
            {"package": {"name": r["name"], "ecosystem": kind[r["ecosystem"]]}} for r in part
        ]
        answer = requests.post(
            "https://api.osv.dev/v1/querybatch",
            json={"queries": queries},
            headers=_HEADERS,
            timeout=60,
        )
        answer.raise_for_status()
        for row, result in zip(part, answer.json()["results"], strict=True):
            if any(v["id"].startswith("MAL-") for v in result.get("vulns", [])):
                names.add(row["name"])
    return names


def select_harmless() -> list[Row]:
    listed = {
        "npm": (_known_names("popular_npm.txt"), _npm_release),
        "pypi": (_known_names("popular_pypi.txt"), _pypi_release),
    }
    top_npm = re.findall(
        r"^\s+'([^']+)'", _npm_file("npm-high-impact", "package/lib/top-download.js"), re.M
    )
    top_pypi = _get("https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json").json()
    every_npm = json.loads(_npm_file("all-the-package-names", "package/names.json"))
    every_pypi = _get(
        "https://pypi.org/simple/", Accept="application/vnd.pypi.simple.v1+json"
    ).json()
    pools = {
        ("npm", "popular"): top_npm,
        ("npm", "random"): every_npm,
        ("pypi", "popular"): [row["project"] for row in top_pypi["rows"]],
        ("pypi", "random"): [project["name"] for project in every_pypi["projects"]],
    }
    # The rules were corrected on widely used packages, and the look-alike check skips them.
    drawn = {
        (ecosystem, tier): _draw(set(pool) - listed[ecosystem][0], HARMLESS[tier] * 3)
        for (ecosystem, tier), pool in pools.items()
    }

    def usable(group: tuple[str, str]) -> list[Row]:
        ecosystem, tier = group
        found = _in_parallel(listed[ecosystem][1], drawn[group])
        rows = [row for row in found if row is not None]
        reported = _reported(rows)
        rows = [row for row in rows if row["name"] not in reported][: HARMLESS[tier]]
        return [
            row
            | {
                "label": "harmless",
                "tier": tier,
                "split": "test" if number % 2 else "calibration",
            }
            for number, row in enumerate(rows)
        ]

    with ThreadPoolExecutor(len(drawn)) as pool:
        return [row for rows in pool.map(usable, drawn) for row in rows]


def select() -> list[Row]:
    rows = [*select_malicious(), *select_harmless()]
    for number, row in enumerate(rows):
        row["id"] = f"{row['ecosystem']}-{row['label']}-{number:04}"
    return rows
