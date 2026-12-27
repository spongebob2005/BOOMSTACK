"""Every package of a plan is scanned, and one without a result is never taken for a clean one."""

import dataclasses
import json
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from boomstack import tree
from boomstack.acquisition.integrity import compute_sri
from boomstack.advisories import Advisory, AdvisoryResult
from boomstack.deadline import NO_DEADLINE, Deadline, OutOfTime
from boomstack.ecosystems.pypi.spec import parse_spec
from boomstack.installers.plan import InstallPlan, PlannedPackage
from boomstack.policy.engine import load_policy
from boomstack.report import build_report, render_text
from boomstack.scan import scan_planned
from boomstack.tree import scan_plan
from tests.conftest import FakeFetcher, StaticAdvisories, serve_pypi
from tests.fixtures.pip_environment import make_wheel
from tests.fixtures.python_packages import TARGET, file_url
from tests.fixtures.work import FatalFetcher
from tests.fixtures.zip_builder import ZipMember, make_zip

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=UTC)
POLICY = load_policy()
DOWNLOADS_AND_RUNS = (
    b"import os\nfrom urllib.request import urlopen\n"
    b"exec(urlopen('http://192.0.2.1/x.py').read())\n"
)


def file_name(name: str) -> str:
    return f"{name}-1.0-py3-none-any.whl"


def index_with(wheels: dict[str, bytes]) -> FakeFetcher:
    fetcher = FakeFetcher()
    for name, data in wheels.items():
        fetcher.responses |= serve_pypi(name, {file_name(name): data}).responses
    return fetcher


def plan_of(wheels: dict[str, bytes], requested: str = "app") -> InstallPlan:
    packages = [
        PlannedPackage(
            name,
            "1.0",
            file_name(name),
            file_url(file_name(name)),
            compute_sri(data, "sha256"),
            requested=name == requested,
        )
        for name, data in wheels.items()
    ]
    return InstallPlan(tuple(packages), (), "pip 26.3")


WHEELS = {name: make_wheel(name, "1.0") for name in ("first", "app", "last")}


def scan(config, plan, fetcher, mode="developer", advisories=None, **options):
    return scan_plan(
        parse_spec("app"),
        plan,
        TARGET,
        config,
        POLICY,
        mode,
        fetcher=fetcher,
        advisories=advisories or StaticAdvisories(),
        now=NOW,
        **options,
    )


def actions(scans) -> dict[str, str]:
    return {item.package.name: item.report["decision"]["action"] for item in scans}


def without_times(report: dict) -> dict:
    report = json.loads(json.dumps(report))
    for entry in (report, *report["stages"], *report["plugins"]):
        del entry["duration_ms"]
    return report


def test_every_package_gets_the_report_a_scan_of_its_own_would_give(config):
    plan, fetcher = plan_of(WHEELS), index_with(WHEELS)
    scans = scan(config, plan, fetcher)
    assert [item.package for item in scans] == list(plan.packages)
    for item in scans:
        run = scan_planned(
            item.package,
            plan.installer,
            parse_spec("app") if item.package.requested else None,
            config,
            POLICY,
            "developer",
            python=TARGET,
            fetcher=fetcher,
            advisories=StaticAdvisories(),
            deadline=NO_DEADLINE,
            now=NOW,
        )
        assert without_times(item.report) == without_times(build_report(run, config, POLICY))
        assert item.report["package"]["name"] == item.package.name
    assert actions(scans) == dict.fromkeys(WHEELS, "allow")
    assert [item.report["target"]["spec"] for item in scans] == ["first==1.0", "app", "last==1.0"]


def test_the_time_a_scan_has_covers_the_analysis(config, monkeypatch):
    given = {}

    def record(*_, **options):
        given.update(options)

    monkeypatch.setattr("boomstack.scan.evaluate", record)
    [package] = plan_of({"app": WHEELS["app"]}).packages
    deadline = Deadline(60)
    scan_planned(
        package,
        "pip 26.3",
        None,
        config,
        POLICY,
        "developer",
        python=TARGET,
        fetcher=index_with(WHEELS),
        advisories=None,
        deadline=deadline,
        now=NOW,
    )
    assert given == {"now": NOW, "deadline": deadline, "added_plugins": ()}


def test_a_dependency_is_judged_like_a_package_that_was_asked_for(config):
    hostile = make_zip(
        [
            ZipMember("last.pth", b"import last_start\n"),
            ZipMember("last_start.py", DOWNLOADS_AND_RUNS),
            ZipMember("last-1.0.dist-info/METADATA", b"Name: last\nVersion: 1.0\n"),
            ZipMember("last-1.0.dist-info/WHEEL", b"Wheel-Version: 1.0\n"),
        ]
    )
    wheels = WHEELS | {"last": hostile}
    scans = scan(config, plan_of(wheels), index_with(wheels))
    assert actions(scans) == {"first": "allow", "app": "allow", "last": "block"}


def test_every_package_is_looked_up(config):
    listed = AdvisoryResult("ok", (Advisory("MAL-2026-1", ""),))
    scans = scan(config, plan_of(WHEELS), index_with(WHEELS), advisories=StaticAdvisories(listed))
    assert actions(scans) == dict.fromkeys(WHEELS, "block")


@pytest.mark.parametrize(("mode", "action"), [("developer", "warn"), ("ci", "block")])
def test_a_scan_that_ends_its_process_is_a_package_nobody_checked(config, mode, action):
    fetcher = FatalFetcher(index_with(WHEELS).responses, fatal=file_url(file_name("first")))
    scans = scan(config, plan_of(WHEELS), fetcher, mode)
    assert actions(scans) == {"first": action, "app": "allow", "last": "allow"}
    report = scans[0].report
    assert (report["risk"]["complete"], report["package"]) == (False, None)
    assert report["target"]["spec"] == "first==1.0"
    assert [f["signal_id"] for f in report["findings"]] == ["acquisition.not_finished"]
    [reason] = report["risk"]["incomplete_reasons"]
    assert reason == "acquisition failed: its process ended without an answer (exit code 7)"
    assert reason in render_text(report, color=False)


def test_whoever_waits_hears_of_every_package_with_or_without_a_result(config):
    done = []
    fetcher = FatalFetcher(index_with(WHEELS).responses, fatal=file_url(file_name("first")))
    plan = plan_of(WHEELS)
    scan(config, plan, fetcher, done=done.append)
    assert sorted(done, key=plan.packages.index) == list(plan.packages)


def test_packages_whose_turn_does_not_come_are_not_left_out(config):
    limits = dataclasses.replace(config.limits, tree_timeout_s=0)
    config = dataclasses.replace(config, limits=limits)
    scans = scan(config, plan_of(WHEELS), index_with(WHEELS))
    assert actions(scans) == dict.fromkeys(WHEELS, "warn")
    assert not any(item.report["risk"]["complete"] for item in scans)


@pytest.mark.parametrize(
    ("seconds", "per_mb", "limit"),
    [
        (600, 5, "its time limit of 300 seconds (limits.scan_timeout_s)"),
        (
            600,
            10_000_000,
            "its time limit of 414 seconds (limits.scan_timeout_s and limits.python_s_per_mb)",
        ),
        (
            299.5,
            5,
            "the time limit of 900 seconds for all packages together (limits.tree_timeout_s)",
        ),
        (
            400,
            10_000_000,
            "the time limit of 900 seconds for all packages together (limits.tree_timeout_s)",
        ),
    ],
)
def test_the_report_names_the_time_limit_that_ended_the_scan(
    config, monkeypatch, seconds, per_mb, limit
):
    left = []

    def out_of_time(_extract, _contents, _limits, deadline):
        left.append(deadline.remaining())
        raise OutOfTime

    limits = dataclasses.replace(config.limits, python_s_per_mb=per_mb)
    config = dataclasses.replace(config, limits=limits)
    monkeypatch.setattr("boomstack.evaluate.run_extractor", out_of_time)
    [package] = plan_of({"app": WHEELS["app"]}).packages
    fetcher, advisories = index_with(WHEELS), StaticAdvisories()
    settings = tree._Settings(
        parse_spec("app"),
        "pip 26.3",
        TARGET,
        config,
        POLICY,
        "developer",
        fetcher,
        advisories,
        NOW,
    )
    report, _ = tree._scan_one(settings, package, seconds)
    [note] = [note for note in report["limitations"] if "The scan stopped at" in note]
    assert note.startswith(f"The scan stopped at {limit}, so")
    named = int(limit.split(" seconds")[0].rsplit(" ", 1)[1])
    assert left[0] == pytest.approx(min(seconds, named), abs=5)


def test_an_empty_plan_needs_no_scan(config, monkeypatch):
    monkeypatch.setattr("boomstack.workers._Worker", None)
    assert scan(config, plan_of({}), FakeFetcher()) == ()


@pytest.mark.parametrize(
    ("allowed", "processors", "expected"), [(4, 16, 4), (4, 2, 2), (4, None, 1)]
)
def test_there_are_never_more_scans_than_processors(
    config, monkeypatch, allowed, processors, expected
):
    given = {}

    def record(*_, **options):
        given.update(options)
        return iter(())

    monkeypatch.setattr(tree, "run_in_workers", record)
    monkeypatch.setattr("os.cpu_count", lambda: processors)
    config = dataclasses.replace(
        config, limits=dataclasses.replace(config.limits, parallel_scans=allowed)
    )
    scan(config, plan_of({}), FakeFetcher())
    assert given["workers"] == expected
    assert given["limit_s"] == config.limits.longest_scan_s
    # The analysis has a minute after the time limit in which it can still give its result.
    assert given["grace_s"] > 60


def test_a_short_failure_of_a_server_is_no_failed_scan():
    answers = [503, 429, 200, 302, 200]
    asked = []

    class Server(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            asked.append(self.client_address)
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(answers.pop(0))
            self.send_header("Retry-After", "600")
            self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_):
            pass

    server = HTTPServer(("127.0.0.1", 0), Server)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        session = tree._session("test")
        session.mount("http://", session.get_adapter("https://"))
        url = f"http://127.0.0.1:{server.server_port}/"
        statuses = [
            session.post(url, data=b"{}", allow_redirects=False, timeout=30).status_code
            for _ in range(2)
        ]
    finally:
        session.close()
        server.shutdown()
        server.server_close()
    assert statuses == [200, 302]
    assert answers == [200]
    assert len(set(asked)) == 1  # one connection for everything
    assert tree._session("test") is session
