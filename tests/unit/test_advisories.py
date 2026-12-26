"""The known-malicious lookup: OSV answers, failures, the answer cache and the scan around them.

OSV answers are replayed from ``tests/fixtures/osv``, recorded from the live API; no test here
uses the network.
"""

import json
import os
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import get_args

import pytest
import requests

from boomstack.advisories import (
    OSV_QUERY_URL,
    Advisory,
    AdvisoryCache,
    AdvisoryResult,
    InvalidAnswer,
    OsvClient,
    parse_osv_page,
)
from boomstack.config import ConfigError, load_config
from boomstack.deadline import NO_DEADLINE, Deadline
from boomstack.models import Ecosystem, PackageIdentity
from boomstack.policy.engine import PolicyError, is_waivable, load_policy
from boomstack.report import build_report, render_text
from boomstack.scan import run_scan
from tests.conftest import REGISTRY, StaticAdvisories, serve
from tests.fixtures.build_fixtures import build

RECORDED = Path(__file__).resolve().parents[1] / "fixtures" / "osv"
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)


def recorded(name: str) -> bytes:
    return (RECORDED / f"{name}.json").read_bytes()


def npm_package(name, version):
    return PackageIdentity("npm", name, version, REGISTRY)


class FakeResponse:
    def __init__(self, status=200, body=b"", headers=None, error=None):
        self.status_code = status
        self.headers = headers or {}
        self._body = body
        self._error = error

    def iter_content(self, size):
        if self._error:
            raise self._error
        yield self._body

    def close(self):
        pass


class FakeSession:
    """Answers each POST with the next response (or raises the next error); records the calls."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []
        self.auth = None

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


def client(*answers, cache=None, max_age=timedelta(hours=168), now=NOW, deadline=NO_DEADLINE):
    session = FakeSession(*answers)
    osv = OsvClient(
        connect_timeout_s=5,
        read_timeout_s=30,
        deadline=deadline,
        cache=cache,
        cache_max_age=max_age,
        session=session,
        clock=lambda: now,
    )
    return osv, session


def slow_client(deadline, connect_timeout_s=5, read_timeout_s=30, cache=None):
    """OSV sends one byte of its answer now and then, so no wait for the next one is ever long."""

    class DrippingResponse(FakeResponse):
        def iter_content(self, size):
            while True:
                time.sleep(0.01)
                yield b" "

    return OsvClient(
        connect_timeout_s=connect_timeout_s,
        read_timeout_s=read_timeout_s,
        deadline=deadline,
        cache=cache,
        cache_max_age=timedelta(hours=168),
        session=FakeSession(DrippingResponse()),
        clock=lambda: NOW,
    )


# Reading OSV answers


def test_malware_is_recognised_by_mal_id_or_by_cwe_506():
    flatmap, _ = parse_osv_page(json.loads(recorded("flatmap-stream-0.1.1")))
    assert {a.id for a in flatmap if a.malicious} == {
        "MAL-2025-20690",
        "GHSA-9x64-5r7x-2q53",
        "GHSA-mh6f-8j2x-4483",
    }
    crossenv, _ = parse_osv_page(json.loads(recorded("crossenv-1.0.0")))
    assert [(a.id, a.malicious) for a in crossenv] == [("GHSA-c2m4-w5hm-vqjw", True)]
    assert crossenv[0].summary == "crossenv is malware"


def test_recorded_answers_for_pypi_are_read_the_same_way():
    num2words, _ = parse_osv_page(json.loads(recorded("pypi-num2words-0.5.15")))
    assert {a.id for a in num2words if a.malicious} == {"MAL-2025-6794", "GHSA-jxr6-qrxx-2ph2"}
    # This record has neither a "MAL-" id nor a weakness type.
    [ultralytics], _ = parse_osv_page(json.loads(recorded("pypi-ultralytics-8.3.41")))
    assert (ultralytics.malicious, ultralytics.describes_malware) == (False, True)


def test_ordinary_vulnerabilities_are_not_malware():
    lodash, token = parse_osv_page(json.loads(recorded("lodash-4.17.15")))
    assert len(lodash) == 5 and not any(a.malicious for a in lodash)
    assert token is None
    assert parse_osv_page(json.loads(recorded("express-5.2.1"))) == ([], None)


@pytest.mark.parametrize(
    "text",
    [
        "A number of releases of ultralytics contained malicious crypto miner software.",
        "Two telnyx versions published containing credential harvesting malware",
        "aiocpa 0.1.13 contains credential harvesting code",
        "A single post-release of dydx-v4-client contained obfuscated multi-stage loader",
        "`exotel` project on PyPI compromised, malicious release made",
        "Compromise of PyTorch Lightning PyPi Package Versions",
        "Telnyx has malicious code in PyPI versions 4.87.1 and 4.87.2",
        "Trojanized pantheon-agents 0.6.1 and 0.6.2 on PyPI ship a credential stealer",
        "Embedded Malicious Code in ctx",
        "Code-execution backdoor in marcador",
        "Malware package cipherbcrypt",
        "Malicious Package in ember-power-timepicker",
        "Malicious npm package: discord-fix",
        "Modified package published to npm, containing malware that exfiltrates private keys",
        "crossenv is malware",
    ],
)
def test_the_wording_of_an_advisory_can_describe_a_malicious_release(text):
    assert Advisory("PYSEC-2024-154", text).describes_malware
    # Many advisories of Python's database have a description but no summary.
    page = {"vulns": [{"id": "PYSEC-2024-154", "summary": " ", "details": text + " More."}]}
    ((advisory,), _) = parse_osv_page(page)
    assert advisory.describes_malware and not advisory.malicious


@pytest.mark.parametrize(
    "text",
    [
        "",
        "Requests vulnerable to .netrc credentials leak via malicious URLs",
        "PyArrow: Arbitrary code execution when loading a malicious data file",
        "Malicious package may avoid detection in python auditing",
        "GuardDog: Unsanitized scan output allows escape injection from malicious package content",
        "Jinja has a sandbox breakout through malicious filenames",
        "An attacker can embed malicious code in a pickle file and bypass the scan",
        "OpenClaw has an Arbitrary Malicious Code Execution Vulnerability",
        "PDM Trojan Lockfile",
        "Malicious users could abuse Sydent to control the content of invitation emails",
        "Pipenv's requirements.txt parsing allows malicious index url in comments",
        # Further down, a description says what an attacker could do.
        "A path traversal weakness. " * 12 + "The archive contains malicious code.",
    ],
)
def test_an_attack_on_a_package_is_not_a_malicious_package(text):
    ((advisory,), _) = parse_osv_page({"vulns": [{"id": "GHSA-a-b", "details": text}]})
    assert not advisory.describes_malware
    assert not Advisory("GHSA-a-b", text).describes_malware


def test_a_classified_advisory_is_not_also_counted_by_its_wording():
    text = "Malicious code in demo (PyPI)"
    result = AdvisoryResult("ok", (Advisory("MAL-2026-1", text), Advisory("PYSEC-2026-1", text)))
    assert [a.id for a in result.malicious] == ["MAL-2026-1"]
    assert [a.id for a in result.suspected] == ["PYSEC-2026-1"]
    assert result.vulnerable == ()


@pytest.mark.parametrize(
    "document",
    [
        [],
        {"vulns": {}},
        {"vulns": ["x"]},
        {"vulns": [{"summary": "no id"}]},
        {"vulns": [{"id": "MAL-1<script>"}]},
        {"vulns": [{"id": "GHSA-a-b", "summary": 3}]},
        {"vulns": [{"id": "GHSA-a-b", "summary": "s", "details": 3}]},
        {"vulns": [{"id": "GHSA-a-b", "database_specific": []}]},
        {"vulns": [{"id": "GHSA-a-b", "database_specific": {"cwe_ids": "CWE-506"}}]},
        {"vulns": [{"id": "GHSA-a-b", "database_specific": {"cwe_ids": [506]}}]},
        {"vulns": [], "next_page_token": 7},
        {"vulns": [], "next_page_token": ""},
    ],
)
def test_a_malformed_part_fails_the_whole_answer(document):
    # Skipping an unreadable advisory could drop the one that marks the package as malicious.
    with pytest.raises(InvalidAnswer):
        parse_osv_page(document)


# Asking OSV


def test_the_query_names_the_exact_version_and_follows_no_redirect():
    osv, session = client(FakeResponse(body=recorded("express-5.2.1")))
    assert osv.lookup(npm_package("express", "5.2.1")) == AdvisoryResult("ok")
    url, kwargs = session.calls[0]
    assert url == OSV_QUERY_URL
    assert kwargs["json"] == {
        "package": {"name": "express", "ecosystem": "npm"},
        "version": "5.2.1",
    }
    assert kwargs["allow_redirects"] is False
    assert kwargs["timeout"] == (5, 30)
    assert session.auth is not None  # no credentials from ~/.netrc


def test_osv_is_asked_about_the_ecosystem_of_the_package():
    asked = {}
    for manager in ("npm", "bun", "pip"):
        identity = PackageIdentity(manager, "requests", "2.34.2", "")
        osv, session = client(FakeResponse(body=b"{}"))
        assert osv.lookup(identity).status == "ok"
        asked[identity.ecosystem] = session.calls[0][1]["json"]["package"]
    assert asked == {
        "npm": {"name": "requests", "ecosystem": "npm"},
        "pypi": {"name": "requests", "ecosystem": "PyPI"},
    }
    assert set(asked) == set(get_args(Ecosystem))


def test_pages_are_followed_and_joined():
    first = {"vulns": [{"id": "GHSA-a-b"}], "next_page_token": "next"}
    second = {"vulns": [{"id": "GHSA-a-b"}, {"id": "MAL-2025-1"}]}
    osv, session = client(
        FakeResponse(body=json.dumps(first).encode()),
        FakeResponse(body=json.dumps(second).encode()),
    )
    result = osv.lookup(npm_package("p", "1.0.0"))
    assert [a.id for a in result.advisories] == ["GHSA-a-b", "MAL-2025-1"]
    assert session.calls[1][1]["json"]["page_token"] == "next"  # noqa: S105 - a page token


def test_endless_paging_is_a_failed_lookup():
    page = json.dumps({"vulns": [], "next_page_token": "again"}).encode()
    osv, _ = client(*[FakeResponse(body=page) for _ in range(10)])
    result = osv.lookup(npm_package("p", "1.0.0"))
    assert (result.status, result.failure_signal) == ("failed", "advisory.invalid_answer")


@pytest.mark.parametrize(
    ("answer", "signal", "detail"),
    [
        (requests.ConnectTimeout(), "advisory.unreachable", "OSV did not answer in time"),
        (requests.ReadTimeout(), "advisory.unreachable", "OSV did not answer in time"),
        (requests.ConnectionError(), "advisory.unreachable", "network error: ConnectionError"),
        (FakeResponse(status=503), "advisory.unreachable", "OSV answered HTTP 503"),
        (FakeResponse(status=302), "advisory.unreachable", "OSV answered HTTP 302"),
        (
            FakeResponse(error=requests.ReadTimeout()),
            "advisory.unreachable",
            "OSV did not finish its answer in time",
        ),
        (FakeResponse(body=b"<html>"), "advisory.invalid_answer", "the answer is not valid JSON"),
        (FakeResponse(body=b"[" * 100_000), "advisory.invalid_answer", "not valid JSON"),
        (
            FakeResponse(headers={"Content-Length": str(10**9)}),
            "advisory.invalid_answer",
            "over the cap",
        ),
    ],
)
def test_every_failure_is_a_failed_lookup_with_its_own_signal(answer, signal, detail):
    osv, _ = client(answer)
    result = osv.lookup(npm_package("p", "1.0.0"))
    assert (result.status, result.failure_signal) == ("failed", signal)
    assert detail in result.detail
    assert result.advisories == ()


# The answer cache


@pytest.mark.parametrize("header", ["\u00b2", "9" * 5000])
def test_an_unusable_content_length_does_not_escape_the_lookup(header):
    osv, _ = client(FakeResponse(body=b"{}", headers={"Content-Length": header}))
    assert osv.lookup(npm_package("express", "5.2.1")).status == "ok"


def test_a_recent_cached_answer_stands_in_when_osv_is_unreachable(tmp_path):
    cache = AdvisoryCache(tmp_path / "osv-cache")
    osv, _ = client(FakeResponse(body=recorded("crossenv-1.0.0")), cache=cache)
    assert osv.lookup(npm_package("crossenv", "1.0.0")).malicious

    later = NOW + timedelta(hours=2)
    offline, _ = client(requests.ConnectTimeout(), cache=cache, now=later)
    result = offline.lookup(npm_package("crossenv", "1.0.0"))
    assert result.status == "ok" and result.recorded_at == NOW
    assert [a.id for a in result.malicious] == ["GHSA-c2m4-w5hm-vqjw"]
    assert "used because OSV did not answer in time" in result.detail


@pytest.mark.parametrize("age", [timedelta(hours=169), timedelta(hours=-1)])
def test_a_stale_or_future_cached_answer_is_not_used(tmp_path, age):
    cache = AdvisoryCache(tmp_path / "osv-cache")
    cache.store(npm_package("express", "5.2.1"), [], NOW)
    offline, _ = client(requests.ConnectTimeout(), cache=cache, now=NOW + age)
    assert offline.lookup(npm_package("express", "5.2.1")).status == "failed"


EXPRESS = npm_package("express", "5.2.1")
CACHED = {
    "schema": "boomstack.osv-cache/v4",
    "package": "npm:express@5.2.1",
    "recorded_at": "2026-12-10T11:00:00+00:00",
    "advisories": [],
}


def cache_with(folder, content):
    """A cache in which ``content`` stands where the answer for express is kept."""
    cache = AdvisoryCache(folder)
    cache.store(EXPRESS, [], NOW)
    [file] = folder.iterdir()
    file.write_bytes(content if isinstance(content, bytes) else json.dumps(content).encode())
    return cache


def test_a_malformed_answer_is_never_replaced_by_a_cached_one(tmp_path):
    cache = AdvisoryCache(tmp_path / "osv-cache")
    cache.store(npm_package("express", "5.2.1"), [], NOW)
    osv, _ = client(FakeResponse(body=b"<html>"), cache=cache, now=NOW + timedelta(hours=1))
    result = osv.lookup(npm_package("express", "5.2.1"))
    assert (result.status, result.failure_signal) == ("failed", "advisory.invalid_answer")
    assert result.recorded_at is None


def test_a_cached_mal_id_is_malicious_whatever_else_the_file_says(tmp_path):
    advisory = {"id": "MAL-2025-1", "summary": "", "cwe_ids": []}
    cache = cache_with(tmp_path, CACHED | {"advisories": [advisory]})
    offline, _ = client(requests.ConnectTimeout(), cache=cache, now=NOW + timedelta(hours=1))
    assert [a.id for a in offline.lookup(npm_package("express", "5.2.1")).malicious] == [
        "MAL-2025-1"
    ]


def test_a_cached_flag_that_contradicts_the_advisory_is_rejected(tmp_path):
    forged = {"id": "MAL-2025-1", "summary": "", "cwe_ids": [], "malicious": False}
    cache = cache_with(tmp_path, CACHED | {"advisories": [forged]})
    offline, _ = client(requests.ConnectTimeout(), cache=cache, now=NOW + timedelta(hours=1))
    assert offline.lookup(npm_package("express", "5.2.1")).status == "failed"


@pytest.mark.parametrize(
    ("recorded_for", "asked_for", "found"),
    [
        ("npm", "pip", False),
        ("pip", "npm", False),
        ("bun", "pip", False),
        ("npm", "bun", True),  # the same package from the same registry
        ("pip", "pip", True),
    ],
)
def test_a_cached_answer_is_never_used_for_another_ecosystem(
    tmp_path, recorded_for, asked_for, found
):
    cache = AdvisoryCache(tmp_path / "osv-cache")
    cache.store(PackageIdentity(recorded_for, "requests", "2.34.2", ""), [], NOW)
    offline, _ = client(requests.ConnectTimeout(), cache=cache, now=NOW + timedelta(hours=1))
    result = offline.lookup(PackageIdentity(asked_for, "requests", "2.34.2", ""))
    assert result.status == ("ok" if found else "failed")


def test_answers_for_two_ecosystems_are_kept_side_by_side(tmp_path):
    cache = AdvisoryCache(tmp_path / "osv-cache")
    npm, pypi = (PackageIdentity(manager, "demo", "1.0.0", "") for manager in ("npm", "pip"))
    malware, _ = parse_osv_page(json.loads(recorded("crossenv-1.0.0")))
    cache.store(npm, malware, NOW)
    cache.store(pypi, [], NOW)
    assert cache.load(npm) == (malware, NOW)
    assert cache.load(pypi) == ([], NOW)


def test_an_answer_in_a_place_of_its_own_is_read(tmp_path):
    # What the tests below change, one thing at a time.
    assert cache_with(tmp_path, CACHED).load(EXPRESS) == ([], NOW - timedelta(hours=1))


@pytest.mark.parametrize(
    "content",
    [
        b"not json",
        b"[]",
        b"",
        CACHED | {"schema": "boomstack.osv-cache/v3"},
        CACHED | {"package": "npm:express@5.2.0"},
        CACHED | {"package": "pypi:express@5.2.1"},
        {key: value for key, value in CACHED.items() if key != "package"},
        CACHED | {"recorded_at": 1},
        CACHED | {"recorded_at": "2026-12-10T11:00:00"},  # without a timezone
        CACHED | {"advisories": {}},
        CACHED | {"advisories": [{"id": "x"}]},
        CACHED | {"advisories": [{"id": "GHSA-1", "summary": "", "cwe_ids": "CWE-506"}]},
        # What the first versions of BoomStack stored.
        CACHED | {"advisories": [{"id": "MAL-2025-1", "summary": "", "malicious": False}]},
    ],
)
def test_a_damaged_cache_can_fail_a_lookup_but_never_pass_one(tmp_path, content):
    cache = cache_with(tmp_path, content)
    offline, _ = client(requests.ConnectTimeout(), cache=cache)
    assert offline.lookup(EXPRESS).status == "failed"
    # A later answer from OSV repairs it.
    osv, _ = client(FakeResponse(body=b"{}"), cache=cache)
    assert osv.lookup(EXPRESS).status == "ok"
    assert cache.load(EXPRESS) == ([], NOW)


def test_a_cache_that_cannot_be_written_does_not_fail_the_lookup(tmp_path):
    blocked = tmp_path / "osv-cache"
    blocked.touch()  # a file where the folder should be
    osv, _ = client(FakeResponse(body=b"{}"), cache=AdvisoryCache(blocked))
    assert osv.lookup(EXPRESS).status == "ok"


STORE_MANY = """
import sys
from datetime import UTC, datetime
from pathlib import Path
from boomstack.advisories import AdvisoryCache
from boomstack.models import PackageIdentity

for number in range(20):
    package = PackageIdentity("pip", sys.argv[2], f"{number}.0", "")
    AdvisoryCache(Path(sys.argv[1])).store(package, [], datetime.now(UTC))
"""


def test_scans_that_store_at_the_same_time_keep_each_others_answers(tmp_path):
    names = [f"package-{number}" for number in range(4)]
    writers = [
        subprocess.Popen([sys.executable, "-c", STORE_MANY, str(tmp_path), name])  # noqa: S603
        for name in names
    ]
    assert [writer.wait(60) for writer in writers] == [0] * 4
    cache = AdvisoryCache(tmp_path)
    missing = [
        f"{name} {number}"
        for name in names
        for number in range(20)
        if cache.load(PackageIdentity("pip", name, f"{number}.0", "")) is None
    ]
    assert missing == []
    assert all(file.suffix == ".json" for file in tmp_path.iterdir())


def test_a_full_cache_drops_its_oldest_answers(tmp_path, monkeypatch):
    monkeypatch.setattr("boomstack.advisories._MAX_CACHED_ANSWERS", 6)
    monkeypatch.setattr("boomstack.advisories._DROPPED_AT_ONCE", 2)
    cache = AdvisoryCache(tmp_path)
    packages = [npm_package("express", f"{number}.0.0") for number in range(7)]
    for age, package in enumerate(packages[:6]):
        known = set(tmp_path.iterdir())
        cache.store(package, [], NOW)
        [file] = set(tmp_path.iterdir()) - known
        os.utime(file, (1_000_000 + age, 1_000_000 + age))
    assert all(cache.load(package) for package in packages[:6])
    cache.store(packages[6], [], NOW)
    assert [cache.load(package) is not None for package in packages] == [False] * 3 + [True] * 4


def test_a_lookup_that_never_ends_is_a_failed_one():
    started = time.monotonic()
    result = slow_client(NO_DEADLINE, 0.05, 0.05).lookup(npm_package("express", "5.2.1"))
    assert time.monotonic() - started < 5
    assert (result.status, result.failure_signal) == ("failed", "advisory.unreachable")
    assert result.detail == "OSV did not answer in time"


def test_a_lookup_ends_with_the_scan_and_the_cache_can_stand_in(tmp_path):
    express = npm_package("express", "5.2.1")
    result = slow_client(Deadline(0.1)).lookup(express)
    assert (result.status, result.detail) == ("failed", "the time limit for the scan was reached")
    cache = AdvisoryCache(tmp_path / "osv-cache")
    cache.store(express, [], NOW)
    result = slow_client(Deadline(0.1), cache=cache).lookup(express)
    assert result.status == "ok"
    assert "used because the time limit for the scan was reached" in result.detail


# The lookup inside a scan


def registry_scan(config, name, *, advisories, version="1.0.0", mode="developer", policy=None):
    # The tarball is the harmless benign fixture; a known-malicious version never reaches it.
    fetcher = serve(name, {version: build("bs-fixture-benign")})
    policy = policy or load_policy()
    run = run_scan(
        f"{name}@{version}", config, policy, mode, fetcher=fetcher, advisories=advisories, now=NOW
    )
    return run, build_report(run, config, policy), fetcher


def test_a_recorded_malware_answer_blocks_before_the_download(config):
    osv, _ = client(FakeResponse(body=recorded("crossenv-1.0.0")))
    run, report, fetcher = registry_scan(config, "crossenv", advisories=osv)

    assert report["decision"]["action"] == "block"
    assert report["decision"]["rule_id"] == "block-known-malicious"
    assert report["exit_code"] == 4
    assert fetcher.requests == [f"{REGISTRY}/crossenv"]  # the tarball was never requested
    stages = {s["id"]: s for s in report["stages"]}
    assert stages["advisories"]["status"] == "ok"
    assert "GHSA-c2m4-w5hm-vqjw" in stages["advisories"]["detail"]
    assert stages["acquisition"]["status"] == "skipped"
    (finding,) = [f for f in report["findings"] if f["signal_id"] == "advisory.known_malicious"]
    assert finding["severity"] == "critical"
    assert finding["evidence"][0]["location"] == "https://osv.dev/vulnerability/GHSA-c2m4-w5hm-vqjw"
    assert "the package was not downloaded" in " ".join(report["risk"]["incomplete_reasons"])
    assert "Advisory:  OSV lists crossenv@1.0.0 as malicious" in render_text(report)


@pytest.mark.parametrize(("mode", "action"), [("developer", "warn"), ("ci", "block")])
def test_a_timed_out_lookup_leaves_the_scan_incomplete(config, mode, action):
    osv, _ = client(requests.ReadTimeout())
    run, report, fetcher = registry_scan(config, "bs-fixture-benign", advisories=osv, mode=mode)

    assert not run.evaluation.assessment.complete
    assert report["risk"]["band"] == "unknown"
    assert (report["decision"]["action"], report["decision"]["rule_id"]) == (
        action,
        "incomplete-scan",
    )
    assert "OSV lookup failed: OSV did not answer in time" in report["risk"]["incomplete_reasons"]
    stages = {s["id"]: s for s in report["stages"]}
    assert stages["advisories"]["status"] == "failed"
    # The package itself is still downloaded and analysed; only the verdict stays open.
    assert stages["features"]["status"] == "ok"
    assert any(f["signal_id"] == "advisory.unreachable" for f in report["findings"])


def test_a_cached_answer_completes_the_scan_and_says_so(config):
    cached = AdvisoryResult("ok", detail="answer recorded at 2026-12-10 09:00 UTC", recorded_at=NOW)
    _, report, _ = registry_scan(config, "bs-fixture-benign", advisories=StaticAdvisories(cached))
    assert report["decision"]["action"] == "allow"
    assert {s["id"]: s for s in report["stages"]}["advisories"]["status"] == "warn"
    assert any("cached OSV answer" in note for note in report["limitations"])


def test_known_vulnerabilities_are_reported_but_not_scored(config):
    advisories = tuple(parse_osv_page(json.loads(recorded("lodash-4.17.15")))[0])
    lookup = StaticAdvisories(AdvisoryResult("ok", advisories))
    _, report, _ = registry_scan(config, "bs-fixture-benign", advisories=lookup)
    (finding,) = [f for f in report["findings"] if f["signal_id"] == "advisory.vulnerable"]
    assert (finding["severity"], finding["contribution"]) == ("info", 0.0)
    assert report["decision"]["action"] == "allow"


@pytest.mark.parametrize(("mode", "action"), [("developer", "warn"), ("ci", "block")])
def test_an_advisory_that_describes_malware_is_a_warning(config, mode, action):
    advisory = Advisory("PYSEC-2024-154", "Releases of demo contained malicious code.")
    lookup = StaticAdvisories(AdvisoryResult("ok", (advisory,)))
    _, report, fetcher = registry_scan(config, "bs-fixture-benign", advisories=lookup, mode=mode)
    assert report["decision"]["action"] == action
    assert report["risk"]["complete"]  # scanned like any other package
    assert len(fetcher.requests) == 2
    (finding,) = [f for f in report["findings"] if f["family"] == "advisory"]
    assert finding["signal_id"] == "advisory.describes_malware"
    assert finding["severity"] == "high"
    assert finding["evidence"][0]["excerpt"] == advisory.summary
    assert "describes bs-fixture-benign@1.0.0 as malicious (PYSEC-2024-154)" in render_text(report)


def test_the_wording_is_judged_again_when_an_answer_comes_from_the_cache(tmp_path):
    body = {"vulns": [{"id": "PYSEC-2024-154", "details": "demo 1.0 contained malware."}]}
    cache = AdvisoryCache(tmp_path / "cache.json")
    osv, _ = client(
        FakeResponse(body=json.dumps(body).encode()),
        requests.ConnectionError(),
        cache=cache,
    )
    identity = npm_package("demo", "1.0.0")
    assert osv.lookup(identity).suspected
    cached = osv.lookup(identity)
    assert cached.recorded_at is not None
    assert cached.suspected


def test_a_local_file_is_never_looked_up(config, tmp_path):
    path = tmp_path / "expresz-1.0.0.tgz"
    path.write_bytes(build("expresz"))
    lookup = StaticAdvisories()
    policy = load_policy()
    run = run_scan(str(path), config, policy, "developer", advisories=lookup, now=NOW)
    report = build_report(run, config, policy)
    assert lookup.lookups == []
    assert {s["id"]: s for s in report["stages"]}["advisories"]["status"] == "skipped"


def test_the_lookup_can_be_turned_off(tmp_path):
    override = tmp_path / "config.toml"
    override.write_text("[advisories]\nenabled = false\n", encoding="utf-8")
    config = load_config(override)
    _, report, _ = registry_scan(config, "bs-fixture-benign", advisories=None)
    assert {s["id"]: s for s in report["stages"]}["advisories"]["status"] == "disabled"
    assert any("turned off" in note for note in report["limitations"])
    assert report["decision"]["action"] == "allow"


@pytest.mark.parametrize(
    "text",
    [
        "[advisories]\nenabled = 1\n",
        "[advisories]\ncache_max_age_hours = 0\n",
        "[advisories]\ncache_max_age_hours = true\n",
        "[advisories]\nurl = 'https://example.test'\n",
    ],
)
def test_advisory_settings_are_validated(tmp_path, text):
    override = tmp_path / "config.toml"
    override.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(override)


def test_advisory_signals_cannot_be_waived(tmp_path):
    assert not is_waivable("advisory.known_malicious")
    assert not is_waivable("advisory.*")
    policy = tmp_path / "policy.toml"
    policy.write_text(
        'version = "t"\n'
        "[[exception]]\n"
        'package = "crossenv@1.0.0"\n'
        'allow_signals = ["advisory.known_malicious"]\n'
        'reason = "reviewed"\n'
        "expires = 2027-01-01\n"
        '[[rule]]\nid = "default"\naction = "allow"\n',
        encoding="utf-8",
    )
    with pytest.raises(PolicyError):
        load_policy(policy)


def test_a_custom_policy_without_the_rule_still_blocks_known_malware(config, tmp_path):
    # A critical advisory alone reaches the block band, so the rule is a guarantee, not the
    # only line of defence.
    policy = tmp_path / "policy.toml"
    policy.write_text(
        'version = "t"\n'
        '[[rule]]\nid = "block-critical"\nwhen = { band = "critical" }\naction = "block"\n'
        '[[rule]]\nid = "default"\naction = "allow"\n',
        encoding="utf-8",
    )
    osv, _ = client(FakeResponse(body=recorded("flatmap-stream-0.1.1")))
    _, report, _ = registry_scan(
        config, "flatmap-stream", version="0.1.1", advisories=osv, policy=load_policy(policy)
    )
    assert (report["decision"]["action"], report["risk"]["band"]) == ("block", "critical")
