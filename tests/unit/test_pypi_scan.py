"""``scan --pm pip`` from the target to the report, while Python code is not analysed."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from boomstack.acquisition.fetch import FetchError
from boomstack.acquisition.integrity import compute_sri
from boomstack.acquisition.pipeline import LocalFileError
from boomstack.advisories import AdvisoryResult, parse_osv_page
from boomstack.policy.engine import load_policy
from boomstack.report import build_report, render_text
from boomstack.scan import run_scan
from tests.conftest import ExpiresAfter, FakeFetcher, StaticAdvisories, serve_pypi
from tests.fixtures.python_packages import (
    METADATA,
    SDIST,
    SDIST_NAME,
    TARGET,
    WHEEL,
    WHEEL_NAME,
    file_url,
    wheel,
)

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
POLICY = load_policy()
RECORDED = Path(__file__).resolve().parents[1] / "fixtures" / "osv"


def scan(config, target, mode="developer", policy=POLICY, **kwargs):
    run = run_scan(
        target, config, policy, mode, package_manager="pip", python=TARGET, now=NOW, **kwargs
    )
    return build_report(run, config, policy)


def test_a_changed_file_is_blocked(config):
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL})
    fetcher.responses[file_url(WHEEL_NAME)] = wheel(METADATA + "Summary: other\n")
    report = scan(config, "demo", fetcher=fetcher)
    assert report["decision"]["action"] == "block"
    # The report keeps what the index promised, not what arrived.
    assert report["package"]["integrity"] == compute_sri(WHEEL, "sha256")
    assert report["package"]["integrity_verified"] is False


@pytest.mark.parametrize(("hashes", "integrity"), [({}, None), ({"sha256": "abc"}, "abc")])
def test_a_file_without_a_usable_hash_is_not_verified(config, hashes, integrity):
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL}, hashes=hashes)
    package = scan(config, "demo", fetcher=fetcher)["package"]
    assert (package["integrity"], package["integrity_verified"]) == (integrity, False)


def test_the_lookup_comes_before_the_download_and_can_stop_it(config):
    advisories, _ = parse_osv_page(
        json.loads((RECORDED / "pypi-num2words-0.5.15.json").read_bytes())
    )
    lookup = StaticAdvisories(AdvisoryResult("ok", tuple(advisories)))
    name = "num2words-0.5.15-py3-none-any.whl"
    fetcher = serve_pypi("num2words", {name: WHEEL})
    report = scan(config, "num2words==0.5.15", fetcher=fetcher, advisories=lookup)
    assert (report["decision"]["action"], report["decision"]["rule_id"]) == (
        "block",
        "block-known-malicious",
    )
    assert fetcher.requests == ["https://pypi.org/simple/num2words/"]
    [identity] = lookup.lookups
    assert (identity.ecosystem, identity.name, identity.version) == ("pypi", "num2words", "0.5.15")
    # Nothing was read, so the report must not say which file was checked.
    assert not any("was checked, the file" in note for note in report["limitations"])


def test_a_file_that_names_another_project_is_the_reason_for_an_incomplete_scan(config):
    other = wheel("Name: other\nVersion: 1.0\n")
    fetcher = serve_pypi("demo", {WHEEL_NAME: other})
    report = scan(config, "demo", fetcher=fetcher)
    assert (
        "the metadata in the file names a different project or version"
        in report["risk"]["incomplete_reasons"]
    )


def test_a_file_for_another_python_leaves_the_scan_incomplete(config):
    newer = wheel(METADATA + "Requires-Python: >=3.13\n")
    report = scan(config, "demo", fetcher=serve_pypi("demo", {WHEEL_NAME: newer}))
    assert "manifest.python_unsupported" in {f["signal_id"] for f in report["findings"]}
    assert (
        "the file asks for another Python than it was chosen for"
        in report["risk"]["incomplete_reasons"]
    )


def test_the_reason_for_a_withdrawal_cannot_reach_the_terminal(config):
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL}, yanked="broken \x1b[31mbuild")
    text = render_text(scan(config, "demo==1.0", fetcher=fetcher))
    assert "broken \\x1b[31mbuild" in text
    assert "\x1b" not in text


def test_an_index_that_cannot_be_reached_is_not_a_clean_scan(config):
    fetcher = FakeFetcher({"https://pypi.org/simple/demo/": FetchError("network error")})
    report = scan(config, "demo", fetcher=fetcher)
    assert (report["package_manager"], report["package"]) == ("pip", None)
    assert report["risk"]["complete"] is False
    assert report["decision"]["action"] != "allow"


def test_a_failed_download_still_says_what_was_chosen(config):
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL})
    fetcher.responses[file_url(WHEEL_NAME)] = FetchError("network error")
    report = scan(config, "demo", fetcher=fetcher)
    package = report["package"]
    assert (package["ecosystem"], package["name"], package["version"]) == ("pypi", "demo", "1.0")
    assert package["tarball_url"] == file_url(WHEEL_NAME)
    assert package["integrity"] == compute_sri(WHEEL, "sha256")
    assert (package["integrity_verified"], package["sha256"]) == (False, None)
    [finding] = report["findings"]
    assert finding["explanation"].startswith("The wheel could not be downloaded")


def test_the_scan_passes_its_time_limit_on(config, tmp_path, monkeypatch):
    path = tmp_path / WHEEL_NAME
    path.write_bytes(WHEEL)
    monkeypatch.setattr("boomstack.scan.Deadline", lambda _seconds: ExpiresAfter(1))
    remote = scan(config, "demo", fetcher=serve_pypi("demo", {WHEEL_NAME: WHEEL}))
    for report in (remote, scan(config, str(path))):
        assert any(f["signal_id"].endswith("out_of_time") for f in report["findings"])


def test_an_unread_format_is_named_as_the_reason(config, tmp_path):
    path = tmp_path / "demo-1.0.tar.xz"
    path.write_bytes(b"\xfd7zXZ\x00")
    reasons = scan(config, str(path))["risk"]["incomplete_reasons"]
    assert "the package has a format that is not read" in reasons


def test_a_wheel_given_to_the_npm_scan_is_a_usage_error(config, tmp_path):
    path = tmp_path / WHEEL_NAME
    path.write_bytes(WHEEL)
    with pytest.raises(LocalFileError, match="--pm pip"):
        run_scan(str(path), config, POLICY, "developer")


@pytest.mark.parametrize(("mode", "action"), [("developer", "warn"), ("ci", "block")])
def test_a_scan_of_a_python_package_is_never_clean(config, tmp_path, mode, action):
    path = tmp_path / WHEEL_NAME
    path.write_bytes(WHEEL)
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL})
    for report in (
        scan(config, "demo", mode, fetcher=fetcher),
        scan(config, str(path), mode),
    ):
        assert (report["risk"]["band"], report["risk"]["complete"]) == ("unknown", False)
        assert report["decision"]["action"] == action
        reasons = report["risk"]["incomplete_reasons"]
        assert reasons[0] == "Python code is not analysed in this version"
        assert not any("time limit" in text for text in reasons + report["limitations"])
        stage = next(s for s in report["stages"] if s["id"] == "features")
        assert (stage["status"], stage["detail"]) == ("skipped", reasons[0])
        assert report["features"] is None


def test_an_incomplete_scan_stays_incomplete_without_any_plugin(config, monkeypatch):
    monkeypatch.setattr("boomstack.evaluate.builtin_plugins", lambda: [])
    report = scan(config, "demo", fetcher=serve_pypi("demo", {WHEEL_NAME: WHEEL}))
    assert report["risk"]["incomplete_reasons"] == ["Python code is not analysed in this version"]


def test_the_checks_that_need_no_code_still_run(config):
    fetcher = serve_pypi(
        "demo", {WHEEL_NAME: WHEEL}, **{"upload-time": "2026-12-23T12:00:00.000000Z"}
    )
    report = scan(config, "demo", fetcher=fetcher)
    plugins = {plugin["id"]: plugin["status"] for plugin in report["plugins"]}
    assert plugins["metadata-anomaly"] == "finding"
    assert plugins["code-behaviour"] == "skipped"
    assert "meta.new_package" in {f["signal_id"] for f in report["findings"]}


def test_the_report_names_the_file_and_the_python_it_was_chosen_for(config):
    report = scan(config, "demo", fetcher=serve_pypi("demo", {WHEEL_NAME: WHEEL}))
    text = render_text(report)
    assert text.startswith("BOOM STACK scan: demo@1.0 (pip, registry, developer mode)")
    assert "Integrity: sha256 verified against pypi.org" in text
    [note] = [note for note in report["limitations"] if WHEEL_NAME in note]
    assert "CPython 3.12.2 on win-amd64" in note
    assert "Other files of version 1.0" in note
    resolution = next(s for s in report["stages"] if s["id"] == "resolution")
    assert resolution["detail"] == f"demo -> 1.0, {WHEEL_NAME} for CPython 3.12.2 on win-amd64"


def test_a_local_report_speaks_of_metadata_not_package_json(config, tmp_path):
    path = tmp_path / SDIST_NAME
    path.write_bytes(SDIST)
    report = scan(config, str(path))
    text = " ".join(report["limitations"] + report["risk"]["incomplete_reasons"])
    assert "its own metadata claims" in text
    assert "pip first runs code of the package" in text
    assert "package.json" not in text
    assert report["package"]["registry"] is None
