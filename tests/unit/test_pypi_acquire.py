"""PyPI packages from the request to the archive contents: what is downloaded, checked and read."""

import dataclasses

import pytest

from boomstack.acquisition import pypi
from boomstack.acquisition.fetch import FetchError, UrlRefused
from boomstack.acquisition.integrity import compute_sri
from boomstack.acquisition.pipeline import LocalFileError
from boomstack.acquisition.pypi import acquire_local_pypi, acquire_planned, acquire_pypi
from boomstack.advisories import Advisory, AdvisoryResult
from boomstack.deadline import Deadline, OutOfTime
from boomstack.ecosystems.errors import PackageNotFound, VersionNotFound
from boomstack.ecosystems.pypi.spec import parse_spec
from boomstack.installers.plan import PlannedPackage
from tests.conftest import ExpiresAfter, FakeFetcher, StaticAdvisories, serve_pypi
from tests.fixtures.python_packages import (
    SDIST,
    SDIST_NAME,
    TARGET,
    WHEEL,
    WHEEL_NAME,
    file_url,
    sdist,
    wheel,
)

INDEX = "https://pypi.org/simple/demo/"


def acquire(config, fetcher, spec="demo", **kwargs):
    return acquire_pypi(parse_spec(spec), config, fetcher, TARGET, **kwargs)


def signals(result) -> list[str]:
    return [finding.signal_id for finding in result.findings]


def statuses(result) -> dict[str, str]:
    return {stage.name: stage.status for stage in result.stages}


def test_a_wheel_is_verified_and_read(config):
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL, SDIST_NAME: SDIST})
    result = acquire(config, fetcher)
    assert result.complete
    assert result.findings == ()
    assert result.identity.spec == "demo@1.0"
    assert (result.identity.package_manager, result.identity.registry) == (
        "pip",
        "https://pypi.org",
    )
    assert result.artifact.integrity == compute_sri(WHEEL, "sha256")
    assert (result.artifact.integrity_verified, result.artifact.integrity_source) == (
        True,
        "registry",
    )
    assert result.contents.get("demo.py").text == "ANSWER = 42\n"
    assert set(statuses(result).values()) == {"ok"}
    assert result.history.release.version == "1.0"
    # Only the file that pip would install is fetched.
    assert fetcher.requests == [INDEX, file_url(WHEEL_NAME)]


def test_a_source_distribution_is_read_when_no_wheel_fits(config):
    native = "demo-1.0-cp312-cp312-manylinux2014_x86_64.whl"
    result = acquire(config, serve_pypi("demo", {native: WHEEL, SDIST_NAME: SDIST}))
    assert result.complete
    assert result.contents.root == "demo-1.0"
    assert any("source distribution" in note for note in result.notes)


def test_a_release_whose_advisory_describes_malware_is_still_scanned(config):
    described = Advisory("PYSEC-1", "Malicious code in demo")
    lookup = StaticAdvisories(AdvisoryResult("ok", (described,)))
    result = acquire(config, serve_pypi("demo", {WHEEL_NAME: WHEEL}), advisories=lookup)
    assert signals(result) == ["advisory.describes_malware"]
    assert result.contents is not None


def test_a_known_malicious_version_is_not_downloaded(config):
    lookup = StaticAdvisories(AdvisoryResult("ok", (Advisory("MAL-1", ""),)))
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL})
    result = acquire(config, fetcher, advisories=lookup)
    assert signals(result) == ["advisory.known_malicious"]
    assert statuses(result)["acquisition"] == "skipped"
    assert result.notes == ()  # nothing was read, so nothing may say which file was checked
    assert fetcher.requests == [INDEX]


def test_a_changed_file_is_never_read(config):
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL})
    fetcher.responses[file_url(WHEEL_NAME)] = SDIST
    result = acquire(config, fetcher)
    assert signals(result) == ["integrity.mismatch"]
    assert result.contents is None and not result.complete


@pytest.mark.parametrize("hashes", [{}, {"sha256": "abc"}, {"sha256": 5}, {"md5": "0" * 32}])
def test_a_file_without_a_usable_hash_is_reported(config, hashes):
    result = acquire(config, serve_pypi("demo", {WHEEL_NAME: WHEEL}, hashes=hashes))
    assert signals(result) == ["integrity.missing"]
    assert not result.artifact.integrity_verified
    assert result.contents is not None


def test_a_file_that_names_another_project_leaves_the_scan_incomplete(config):
    other = wheel("Name: other\nVersion: 1.0\n")
    result = acquire(config, serve_pypi("demo", {WHEEL_NAME: other}))
    assert signals(result) == ["manifest.identity_mismatch"]
    assert not result.complete


def test_a_withdrawn_file_is_only_used_and_reported_when_asked_for(config):
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL}, yanked="broken build")
    with pytest.raises(VersionNotFound):
        acquire(config, fetcher)
    result = acquire(config, fetcher, "demo==1.0")
    assert signals(result) == ["release.yanked"]
    assert result.findings[0].evidence[0].excerpt == "broken build"
    assert result.complete


@pytest.mark.parametrize(
    ("answer", "signal"),
    [
        (b"not json", "acquisition.registry_invalid"),
        (b"[]", "acquisition.registry_invalid"),
        (FetchError("network error"), "acquisition.registry_unreachable"),
        (UrlRefused("refused"), "acquisition.host_mismatch"),
    ],
)
def test_an_unusable_index_answer_is_a_failed_stage(config, answer, signal):
    result = acquire(config, FakeFetcher({INDEX: answer}))
    assert signals(result) == [signal]
    assert statuses(result) == {"resolution": "failed"}
    assert not result.complete


def test_a_failed_lookup_leaves_the_scan_incomplete(config):
    failed = AdvisoryResult("failed", detail="down", failure_signal="advisory.unreachable")
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL})
    result = acquire(config, fetcher, advisories=StaticAdvisories(failed))
    assert result.contents is not None and not result.complete


def test_unknown_projects_and_versions_are_raised_for_the_cli(config):
    with pytest.raises(PackageNotFound):
        acquire(config, FakeFetcher())
    with pytest.raises(VersionNotFound):
        acquire(config, serve_pypi("demo", {WHEEL_NAME: WHEEL}), "demo==9.9")


def test_running_out_of_time_while_choosing_the_file_is_a_failed_stage(config):
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL})
    result = acquire(config, fetcher, deadline=ExpiresAfter(0))
    assert signals(result) == ["acquisition.out_of_time"]
    assert result.contents is None and not result.complete


def test_running_out_of_time_in_the_history_is_said(config, monkeypatch):
    passed = []

    def too_late(*arguments):
        passed.extend(arguments)
        raise OutOfTime

    monkeypatch.setattr(pypi, "package_history", too_late)
    deadline = Deadline(60)
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL})
    result = acquire(config, fetcher, deadline=deadline)
    assert deadline in passed
    assert signals(result) == ["analysis.out_of_time"]
    assert result.history is None
    assert result.contents is not None and not result.complete


@pytest.mark.parametrize(("name", "data"), [(WHEEL_NAME, WHEEL), (SDIST_NAME, SDIST)])
def test_wherever_the_time_runs_out_the_result_is_incomplete(config, name, data):
    fetcher = serve_pypi("demo", {name: data})
    checks = 0
    while not (result := acquire(config, fetcher, deadline=ExpiresAfter(checks))).complete:
        assert any(signal.endswith("out_of_time") for signal in signals(result))
        checks += 1
    assert checks > 2


@pytest.mark.parametrize(("name", "data"), [(WHEEL_NAME, WHEEL), (SDIST_NAME, SDIST)])
def test_the_time_limit_covers_reading_a_local_file(config, tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(data)
    result = acquire_local_pypi(path, config, ExpiresAfter(1))
    assert "analysis.out_of_time" in signals(result)
    assert not result.complete


@pytest.mark.parametrize(
    ("name", "data"),
    [(WHEEL_NAME, WHEEL), (SDIST_NAME, SDIST)],
)
def test_a_local_file_is_read_and_vouched_for_by_nothing(config, tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(data)
    result = acquire_local_pypi(path, config)
    assert result.complete
    assert (result.identity.package_manager, result.identity.spec) == ("pip", "demo@1.0")
    assert result.identity.registry == ""
    assert (result.artifact.integrity_source, result.artifact.integrity_verified) == (
        "computed",
        False,
    )
    assert (result.release, result.history, result.advisories) == (None, None, None)


@pytest.mark.parametrize(
    ("metadata", "spec"),
    [
        ("Name: Demo.Pkg\nVersion: v1.0.0\n", "demo-pkg@1.0.0"),
        ("Name: demo\nName: Demo\nVersion: 1.0\n", "demo@1.0"),
        ("Name: demo\nName: other\nVersion: 1.0\n", "unknown@1.0"),
        ("Name: demo\nVersion: 1.0\nVersion: 2.0\n", "demo@unknown"),
        ("Name: ../x\nVersion: 1.0\n", "unknown@1.0"),
        ("Name: demo\nVersion: latest\n", "demo@unknown"),
        ("Summary: nothing\n", "unknown@unknown"),
    ],
)
def test_a_local_file_is_named_only_by_clear_metadata(config, tmp_path, metadata, spec):
    path = tmp_path / WHEEL_NAME
    path.write_bytes(wheel(metadata))
    assert acquire_local_pypi(path, config).identity.spec == spec


def test_a_local_source_distribution_without_metadata_is_incomplete(config, tmp_path):
    path = tmp_path / SDIST_NAME
    path.write_bytes(sdist(None))
    result = acquire_local_pypi(path, config)
    assert signals(result) == ["manifest.missing"]
    assert result.identity.spec == "unknown@unknown"
    assert not result.complete


@pytest.mark.parametrize("name", ["demo.txt", "demo", "demo.WHL", "demo.tar.zst"])
def test_other_local_files_are_refused(config, tmp_path, name):
    path = tmp_path / name
    path.write_bytes(WHEEL)
    with pytest.raises(LocalFileError, match="not named like"):
        acquire_local_pypi(path, config)


def test_limits_apply_to_local_files(config, tmp_path):
    path = tmp_path / WHEEL_NAME
    path.write_bytes(b"0" * (1024 * 1024 + 1))
    small = dataclasses.replace(config, limits=dataclasses.replace(config.limits, max_tarball_mb=1))
    with pytest.raises(LocalFileError, match="larger than"):
        acquire_local_pypi(path, small, Deadline(60))


# A file from pip's plan


PLANNED = PlannedPackage(
    "demo", "1.0", WHEEL_NAME, file_url(WHEEL_NAME), compute_sri(WHEEL, "sha256"), requested=True
)
NEWER_SDIST = "demo-2.0.tar.gz"


def acquire_plan(config, fetcher, package=PLANNED, asked="demo", **kwargs):
    spec = asked and parse_spec(asked)
    return acquire_planned(package, "pip 26.3", spec, config, fetcher, TARGET, **kwargs)


def newer_versions(result) -> list[str]:
    return [note for note in result.notes if "is newer" in note]


def test_the_file_of_the_plan_is_the_one_that_is_read(config):
    # Without a plan, the wheel of the newest version would be taken.
    newer = "demo-3.0-py3-none-any.whl"
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL, newer: WHEEL})
    result = acquire_plan(config, fetcher)
    assert result.complete and result.findings == ()
    assert (result.identity.spec, result.release.url) == ("demo@1.0", file_url(WHEEL_NAME))
    assert result.artifact.integrity == PLANNED.integrity
    assert file_url(newer) not in fetcher.requests
    chosen = f"demo==1.0, {WHEEL_NAME} for CPython 3.12.2 on win-amd64"
    assert result.stages[0].detail == f"pip 26.3 chose {chosen}"
    [note] = result.notes
    assert note.startswith(f"Only {WHEEL_NAME} was checked, the file that pip 26.3 chose for ")


@pytest.mark.parametrize(
    ("asked", "said"),
    [("demo", True), ("demo==1.0", False), (None, False)],
)
def test_a_newer_version_without_a_wheel_is_mentioned_to_whoever_asked(config, asked, said):
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL, NEWER_SDIST: SDIST})
    notes = newer_versions(acquire_plan(config, fetcher, asked=asked))
    assert bool(notes) == said
    if said:
        assert "Version 2.0 of demo is newer, but PyPI has no wheel of it" in notes[0]


@pytest.mark.parametrize(
    "others",
    [
        {"demo-0.9.tar.gz": SDIST},
        {"demo-2.0-py3-none-any.whl": WHEEL},  # left out by pip for another reason
        {"demo-2.0-cp39-cp39-win_amd64.whl": WHEEL},
    ],
)
def test_other_versions_are_not_mentioned(config, others):
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL, **others})
    assert newer_versions(acquire_plan(config, fetcher)) == []


def test_the_same_version_is_never_called_newer(config):
    # A wheel that pip takes and BoomStack does not think fits, beside the source of that version.
    name = "demo-1.0-cp312-cp312-win_amd64.whl"
    package = dataclasses.replace(PLANNED, file_name=name, url=file_url(name))
    fetcher = serve_pypi("demo", {name: WHEEL, SDIST_NAME: SDIST})
    result = acquire_plan(config, fetcher, package)
    assert result.contents is not None
    assert newer_versions(result) == []


OTHER = compute_sri(SDIST, "sha256")


@pytest.mark.parametrize(
    ("changed", "detail"),
    [
        ({"file_name": "demo-1.0-py2-none-any.whl"}, "which PyPI does not list"),
        ({"integrity": OTHER}, "in different ways"),
        ({"url": file_url(f"other/{WHEEL_NAME}")}, "in different ways"),
    ],
)
def test_an_index_that_contradicts_the_plan_leaves_the_package_unchecked(config, changed, detail):
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL})
    result = acquire_plan(config, fetcher, dataclasses.replace(PLANNED, **changed))
    assert not result.complete and result.contents is None
    assert signals(result) == ["acquisition.registry_invalid"]
    assert detail in result.stages[0].detail
    assert result.identity.spec == "demo@1.0"
    assert fetcher.requests == [INDEX]


def test_an_index_without_a_digest_for_the_planned_file_is_no_confirmation(config):
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL}, hashes={})
    assert signals(acquire_plan(config, fetcher)) == ["acquisition.registry_invalid"]


def test_a_planned_project_that_is_gone_is_a_failed_stage_and_no_wrong_name(config):
    result = acquire_plan(config, FakeFetcher())
    assert signals(result) == ["acquisition.registry_invalid"]
    assert f"pip chose {WHEEL_NAME}, but project not found" in result.stages[0].detail


def test_bytes_that_differ_from_the_plan_are_not_read(config):
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL})
    fetcher.responses[file_url(WHEEL_NAME)] = SDIST
    result = acquire_plan(config, fetcher)
    assert signals(result) == ["integrity.mismatch"]
    assert result.contents is None and not result.complete


def test_the_time_limit_holds_while_the_planned_file_is_compared(config):
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL, NEWER_SDIST: SDIST})
    result = acquire_plan(config, fetcher, deadline=ExpiresAfter(1))
    assert signals(result) == ["acquisition.out_of_time"]


def test_an_index_entry_with_too_many_parts_is_an_incomplete_scan(config):
    limits = dataclasses.replace(config.limits, max_packument_parts=5)
    small = dataclasses.replace(config, limits=limits)
    fetcher = serve_pypi("demo", {WHEEL_NAME: WHEEL})
    result = acquire_pypi(parse_spec("demo"), small, fetcher, TARGET)
    assert not result.complete
    assert [f.signal_id for f in result.findings] == ["archive.limit_exceeded"]
