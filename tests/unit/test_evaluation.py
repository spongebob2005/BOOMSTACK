"""The evaluation tools. Every package here is made up and harmless."""

import base64
import hashlib
import io
import json
import socket
import tarfile
import zipfile
from types import SimpleNamespace

import pytest
from tools.evaluation import fetch, likeness, measure, repack, scan, select
from tools.evaluation.__main__ import OUTPUT, _first_scores, _results
from tools.evaluation.measure import Rate, Thresholds
from tools.evaluation.report import render


def zipped(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for path, text in files.items():
            archive.writestr(path, text)
    return buffer.getvalue()


def tarred(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for path, text in files.items():
            member = tarfile.TarInfo(path)
            member.size = len(text)
            archive.addfile(member, io.BytesIO(text.encode()))
    return buffer.getvalue()


def sample(data, **fields):
    blob = hashlib.sha1(b"blob %d\0%b" % (len(data), data), usedforsecurity=False).hexdigest()
    row = {"id": "x", "ecosystem": "npm", "label": "intent", "split": "test", "name": "abc"}
    return row | {"version": "1.0.0", "git_sha": blob, "url": ""} | fields


NPM = {
    "tmp/t1/abc/package/package.json": '{"name": "abc", "version": "1.0.0"}',
    "tmp/t1/abc/package/index.js": "module.exports = 1;",
    "tmp/t1/abc/package_info-abc-1.0.0.json": '{"maintainers": []}',
}


def test_an_npm_sample_is_rebuilt_without_what_the_dataset_added():
    kind, files = repack.package_files(sample(b""), zipped(NPM))
    assert (kind, set(files)) == ("npm", {"package.json", "index.js"})


@pytest.mark.parametrize(
    ("paths", "kind", "expected"),
    [
        (
            ["t/a/a-1.dist-info/METADATA", "t/a/a/x.py"],
            "wheel",
            {"a-1.dist-info/METADATA", "a/x.py"},
        ),
        (["a-1/PKG-INFO", "a-1/setup.py", "a-1/a.egg-info/PKG-INFO"], "sdist", None),
        (["t/a/main.py/main.py", "t/a/a-1.dist-info/METADATA/METADATA"], "wheel", None),
    ],
)
def test_python_samples_are_recognised(paths, kind, expected):
    data = zipped(dict.fromkeys(paths, "x"))
    found, files = repack.package_files(sample(b"", ecosystem="pypi"), data)
    assert found == kind
    if expected:
        assert set(files) == expected
    if "t/a/main.py/main.py" in paths:
        assert set(files) == {"main.py", "a-1.dist-info/METADATA"}


def test_a_folder_that_is_no_package_is_not_scanned():
    with pytest.raises(repack.Unusable):
        repack.package_files(sample(b"", ecosystem="pypi"), zipped({"sources/readme.md": "x"}))


def test_a_harmless_package_and_a_sample_with_the_same_files_get_the_same_result():
    inside = {"package.json": NPM["tmp/t1/abc/package/package.json"], "index.js": "eval(x)"}
    published = tarred({f"package/{path}": text for path, text in inside.items()})
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(published).digest()).decode()
    harmless = sample(b"", label="harmless", integrity=integrity, shasum="")
    del harmless["git_sha"]
    collected = zipped({f"tmp/t/abc/package/{path}": text for path, text in inside.items()})
    results = [
        scan.scan_one(harmless, published),
        scan.scan_one(sample(collected), collected),
    ]
    for result in results:
        assert "unusable" not in result
        for field in ("label", "seconds"):
            del result[field]
    assert results[0] == results[1]
    assert results[0]["signals"]


def test_a_download_with_another_hash_is_not_opened():
    assert scan.scan_one(sample(b"one"), b"two")["unusable"] == "wrong hash"


def test_samples_are_not_opened_where_there_is_a_network(monkeypatch):
    monkeypatch.setattr(socket, "if_nameindex", lambda: [(1, "lo"), (2, "eth0")], raising=False)
    with pytest.raises(scan.NotIsolated):
        scan.require_isolation()
    monkeypatch.setattr(socket, "if_nameindex", lambda: [(1, "lo")], raising=False)
    scan.require_isolation()


def test_without_bubblewrap_nothing_is_scanned(monkeypatch, tmp_path):
    monkeypatch.setattr(scan.shutil, "which", lambda name: None)
    with pytest.raises(scan.NotIsolated):
        scan.sandbox_command(tmp_path / "selection.json", tmp_path)


def test_a_wrong_download_is_not_kept(monkeypatch, tmp_path):
    class Answer(SimpleNamespace):
        __enter__ = lambda self: self  # noqa: E731
        __exit__ = lambda self, *args: None  # noqa: E731

    answer = Answer(raise_for_status=lambda: None, iter_content=lambda size: [b"other"])
    monkeypatch.setattr(fetch.requests, "get", lambda *args, **kwargs: answer)
    row = sample(b"expected")
    assert fetch.fetch(row, tmp_path) == "wrong hash"
    assert not list(tmp_path.iterdir())
    answer.iter_content = lambda size: [b"expec", b"ted"]
    assert fetch.fetch(row, tmp_path) == ""
    assert fetch.stored(row, tmp_path).read_bytes() == b"expected"


def test_no_package_is_in_both_halves():
    entries = [
        {"path": f"{name}/1.0/{date}-{name}-v1.0.zip", "size": 1, "sha": f"{name}{date}"}
        for name, date in [("a", "2025-01-01"), ("a", "2026-02-01"), ("b", "2026-01-01")]
        + [("c", "2025-12-31"), ("@s@d", "2026-03-01")]
    ]
    samples = [*select.samples_in(entries, "npm", "intent")]
    chosen = select.choose_samples(samples, {"calibration": 9, "test": 9})
    by_split = {s: {r["name"] for r in chosen if r["split"] == s} for s in ("calibration", "test")}
    assert by_split == {"calibration": {"a", "c"}, "test": {"b", "@s/d"}}


def test_the_choice_stays_the_same_when_the_list_grows():
    names = [f"p{i}" for i in range(50)]
    first = select._draw(names, 10)
    grown = select._draw([*names, *(f"q{i}" for i in range(5))], 10)
    assert len({*first} & {*grown}) >= 5
    assert first == select._draw(reversed(names), 10)


def code(name, text, label="intent"):
    fingerprint = likeness.sketch({"index.js": text.encode()}, name)
    return {"ecosystem": "npm", "label": label} | fingerprint


def test_copies_under_other_names_are_one_group():
    lines = "\n".join(f"const v{chr(97 + i)} = load('host', {i});" for i in range(20))
    first = code("abc", f"// abc 1.0\n{lines}")
    copy = code("xyz", f"// xyz 2.7\n{lines}")
    other = code("abc", "function add(a, b) { return a + b } module.exports = add")
    group = likeness.groups([first, copy, other])
    assert group[0] == group[1] != group[2]


def test_hijacked_packages_with_the_same_payload_are_one_group():
    payload = "".join(f"run(step{i});" for i in range(400))

    def hijacked(name, label):
        own = "".join(f"function {name}{i}(a) {{ return a * {name} }}\n" for i in range(900))
        files = {"index.js": own.encode(), "setup.js": payload.encode()}
        return {"ecosystem": "npm", "label": label} | likeness.sketch(files, "none")

    for label, alike in (("compromised", True), ("harmless", False)):
        a, b = likeness.groups([hijacked("left", label), hijacked("right", label)])
        assert (a == b) is alike


def scored(*scores, complete=True):
    return [{"score": s, "complete": complete, "group": i} for i, s in enumerate(scores)]


def test_each_group_has_one_vote():
    rows = [{"group": 1, "hit": True}] * 9 + [{"group": 2, "hit": False}]
    result = measure.rate(rows, lambda row: row["hit"])
    assert (result.share, result.different, result.packages) == (0.5, 2, 10)


def test_the_interval_is_wilsons():
    low, high = Rate(0.9, 100, 100).interval
    assert (round(low, 3), round(high, 3)) == (0.826, 0.945)
    assert Rate(0.0, 0, 0).interval == (0.0, 1.0)


def test_thresholds_keep_to_the_limits_and_are_the_lowest_that_do():
    harmless = scored(*[0.0] * 94, 0.3, 0.3, 0.5, 0.5, 0.5, 0.9)
    found = measure.calibrate(harmless)
    assert found == Thresholds(0.31, 0.51)
    assert measure.rate(harmless, lambda r: found.action(r) != "allow").share <= 0.05


def test_a_package_that_was_not_read_completely_gets_a_warning():
    (row,) = scored(0.0, complete=False)
    assert Thresholds(0.4, 0.75).action(row) == "warn"


def test_the_thresholds_give_the_decision_of_the_scanner():
    data = zipped(NPM | {"tmp/t1/abc/package/index.js": "eval(atob('" + "QUJD" * 90 + "'))"})
    result = scan.scan_one(sample(data), data)
    assert Thresholds(0.40, 0.75).action(result) == result["action"]
    json.dumps(result)


def test_a_dropped_connection_is_tried_again(monkeypatch, tmp_path):
    outcomes = iter(["ConnectionError", "HTTPError 429", ""])
    pauses = []
    monkeypatch.setattr(fetch, "fetch", lambda row, folder: next(outcomes))
    monkeypatch.setattr(fetch.time, "sleep", pauses.append)
    assert fetch.fetch_patiently(sample(b""), tmp_path) == ""
    assert pauses == [0, 5, 20]


def test_the_report_is_what_the_stored_results_give():
    results = _results()
    harmless = [
        r
        for r in results
        if r["label"] == "harmless" and r["split"] == "calibration" and "unusable" not in r
    ]
    chosen = measure.calibrate(harmless)
    text = render(results, _first_scores(), Thresholds(0.40, 0.75), chosen, "SETUP")
    published = OUTPUT.read_text("utf-8")
    for part in text.split("SETUP"):
        assert part in published


def test_the_report_compares_with_the_first_scan():
    rows = [
        {"id": f"{split}-{label}", "split": split, "label": label, "score": score, "group": group}
        | {
            "ecosystem": "npm" if split == "test" else "pypi",
            "tier": "popular",
            "complete": True,
            "signals": [],
            "rules": [],
        }
        | {"seconds": 0.1}
        for split in ("calibration", "test")
        for group, (label, score) in enumerate((("intent", 0.8), ("harmless", 0.0)))
    ]
    first = {row["id"]: (0.1, True) for row in rows}
    limits = Thresholds(0.40, 0.75)
    text = render([*rows, {**rows[0], "id": "again"}], first, limits, limits, "")
    (line,) = [li for li in text.splitlines() if li.startswith("| Test, malicious |")]
    assert line.split("|")[2:4] == [" 1 ", " 1 "]
    assert [cell.split("%")[0].strip() for cell in line.split("|")[4:8]] == [
        *("0.0", "100.0", "0.0", "100.0")
    ]


def test_the_report_and_the_results_hold_no_code_of_a_sample():
    allowed = {"id", "ecosystem", "label", "split", "tier", "name", "version", "group", "kind"}
    allowed |= {"size", "seconds", "score", "complete", "action", "rules", "signals"}
    for row in _results():
        assert "unusable" in row or set(row) == allowed
