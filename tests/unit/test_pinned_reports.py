"""npm scans report what they reported before, apart from fields that were added."""

import json

import pytest

from tests.fixtures.pinned_reports import CASES, PINNED_DIR, pinned_path, scan_case

REBUILD = "if this is intended, rebuild and review: python -m tests.fixtures.pinned_reports"


def differences(pinned, current, where="report"):
    """Where ``current`` does not keep ``pinned``. A new key in an object is not a difference."""
    if isinstance(pinned, dict) and isinstance(current, dict):
        found = []
        for key, value in pinned.items():
            if key in current:
                found += differences(value, current[key], f"{where}.{key}")
            else:
                found.append(f"{where}.{key} is gone")
        return found
    if isinstance(pinned, list) and isinstance(current, list) and len(pinned) == len(current):
        return [
            line
            for n, (a, b) in enumerate(zip(pinned, current, strict=True))
            for line in differences(a, b, f"{where}[{n}]")
        ]
    # 1 == 1.0 == True in Python, but not to a program that reads the JSON.
    if type(pinned) is type(current) and pinned == current:
        return []
    return [f"{where}: {pinned!r} became {current!r}"]


@pytest.mark.parametrize("name", CASES)
def test_npm_report_is_unchanged(name):
    pinned = json.loads(pinned_path(name).read_text(encoding="utf-8"))
    current = scan_case(name)
    found = differences(pinned["report"], json.loads(json.dumps(current["report"])))
    found += differences(pinned["text"], current["text"], "text")
    assert not found, "\n".join([*found[:20], REBUILD])


def test_every_pinned_file_has_a_case():
    assert {path.stem for path in PINNED_DIR.glob("*.json")} == set(CASES)


def test_differences_allows_only_additions():
    assert differences({"a": 1}, {"a": 1, "b": 2}) == []
    assert differences({"a": 1}, {"b": 2}) == ["report.a is gone"]
    assert differences({"a": [1]}, {"a": [1, 2]})
    assert differences({"a": 1}, {"a": 1.0})
    assert differences({"a": None}, {"a": 0})
