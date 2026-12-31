"""The boomstack.report/v1 contract (docs/report-v1.md) and the terminal view built from it."""

import base64
import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from boomstack.acquisition.fetch import FetchError
from boomstack.deadline import OutOfTime
from boomstack.policy.engine import load_policy
from boomstack.report import (
    SCHEMA,
    STAGE_IDS,
    build_report,
    dump_report,
    render_text,
    scan_outcome,
    terminal_safe,
)
from boomstack.scan import classify_target, run_scan
from tests.conftest import (
    REGISTRY,
    ExpiresAfter,
    FakeFetcher,
    packument,
    serve,
    serve_too_large,
)
from tests.fixtures.build_fixtures import Member, build, make_tgz, manifest
from tests.fixtures.report_sample import SAMPLE_PATH, sample_report

ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
POLICY = load_policy()

TOP_LEVEL = [
    "schema",
    "generated_at",
    "tool",
    "command",
    "mode",
    "package_manager",
    "target",
    "package",
    "stages",
    "features",
    "plugins",
    "findings",
    "risk",
    "decision",
    "install",
    "limitations",
    "exit_code",
    "duration_ms",
    "dependencies",
    "already_installed",
    "replaced",
    "conflicts",
    "for_other_systems",
]
PACKAGE_KEYS = {
    "ecosystem",
    "name",
    "version",
    "registry",
    "tarball_url",
    "integrity",
    "integrity_source",
    "integrity_verified",
    "sha256",
    "size_bytes",
    "file_count",
}
FINDING_KEYS = {
    "id",
    "plugin_id",
    "plugin_version",
    "signal_id",
    "family",
    "severity",
    "confidence",
    "weight",
    "contribution",
    "in_script",
    "counted",
    "suppressed_by",
    "explanation",
    "evidence",
}
STAGE_STATUSES = {"ok", "warn", "failed", "skipped", "disabled"}


def local_report(config, tmp_path, name, mode="developer", policy=POLICY, data=None):
    path = tmp_path / f"{name}.tgz"
    path.write_bytes(data if data is not None else build(name))
    run = run_scan(str(path), config, policy, mode, now=NOW)
    return build_report(run, config, policy)


def registry_report(config, spec, fetcher, mode="developer", policy=POLICY):
    run = run_scan(spec, config, policy, mode, fetcher=fetcher, now=NOW)
    return build_report(run, config, policy)


def assert_contract(report):
    """The parts of the contract every report must meet, whatever happened in the scan."""
    assert list(report)[: len(TOP_LEVEL)] == TOP_LEVEL
    assert report["schema"] == SCHEMA
    assert report["generated_at"].endswith("Z")
    assert report["tool"]["name"] == "boomstack"
    assert report["command"] == "scan"
    assert report["install"] is None
    assert [s["id"] for s in report["stages"]] == list(STAGE_IDS)
    assert all(s["status"] in STAGE_STATUSES for s in report["stages"])
    stages = {s["id"]: s for s in report["stages"]}
    assert stages["ml"]["status"] == "disabled"
    assert stages["install"]["status"] == "skipped"
    if report["package"] is not None:
        assert set(report["package"]) == PACKAGE_KEYS
    statuses = {"finding", "no_finding", "skipped", "error"}
    assert all(p["status"] in statuses for p in report["plugins"])
    assert all((p["error"] is None) == (p["status"] != "error") for p in report["plugins"])

    findings = report["findings"]
    assert [f["id"] for f in findings] == [f"f{n}" for n in range(1, len(findings) + 1)]
    for finding in findings:
        assert set(finding) >= FINDING_KEYS
        assert finding["family"] == finding["signal_id"].split(".")[0]
        assert finding["contribution"] == pytest.approx(finding["weight"] * finding["confidence"])
        assert all(len(e["excerpt"]) <= 200 for e in finding["evidence"])
    keys = [
        (-f["contribution"], f["signal_id"], f["evidence"][0]["location"] if f["evidence"] else "")
        for f in findings
    ]
    assert keys == sorted(keys)
    # Exactly one counted finding per risk group, and never a waived one.
    counted_groups = [f["group"] for f in findings if f["counted"]]
    assert len(counted_groups) == len(set(counted_groups))
    assert set(counted_groups) == {f["group"] for f in findings if not f["suppressed_by"]}
    assert not any(f["counted"] for f in findings if f["suppressed_by"])

    risk = report["risk"]
    assert risk["components"]["s_ml"] is None
    assert risk["ml"]["enabled"] is False
    assert risk["thresholds"]["calibrated"] is False
    assert risk["complete"] == (not risk["incomplete_reasons"])
    assert [r["id"] for r in risk["rules_fired"]] == [
        r.split(":")[0].removeprefix("rule ") for r in risk["reasons"] if r.startswith("rule ")
    ]
    decision = report["decision"]
    assert decision["effective_action"] in ("allow", "block")
    assert report["exit_code"] == scan_outcome(decision["action"])[2]
    # The JSON round-trips and is plain ASCII.
    text = dump_report(report)
    assert text.isascii()
    assert json.loads(text) == report


@pytest.mark.parametrize(
    ("fixture", "action", "effective", "exit_code"),
    [
        ("bs-fixture-benign", "allow", "allow", 0),
        ("expresz", "warn", "block", 3),
        ("bs-fixture-install-remote", "block", "block", 4),
        ("bs-fixture-traversal", "block", "block", 4),
        ("bs-fixture-bomb", "warn", "block", 3),
    ],
)
def test_local_fixtures_meet_the_contract(config, tmp_path, fixture, action, effective, exit_code):
    report = local_report(config, tmp_path, fixture)
    assert_contract(report)
    assert report["target"] == {
        "kind": "local",
        "spec": None,
        "path": str(tmp_path / f"{fixture}.tgz"),
    }
    assert report["package"]["integrity_source"] == "computed"
    assert report["package"]["integrity_verified"] is False
    assert report["package"]["registry"] is None
    stages = {s["id"]: s for s in report["stages"]}
    assert stages["resolution"]["status"] == "skipped"
    assert report["features"]["schema"] == "npm-features-v1"
    assert (report["decision"]["action"], report["decision"]["effective_action"]) == (
        action,
        effective,
    )
    assert report["exit_code"] == exit_code
    assert any("local file" in note for note in report["limitations"])


def test_ci_mode_turns_a_warn_into_a_block(config, tmp_path):
    report = local_report(config, tmp_path, "expresz", mode="ci")
    assert report["mode"] == "ci"
    assert (report["decision"]["action"], report["exit_code"]) == ("block", 4)


def test_install_time_findings_are_marked(config, tmp_path):
    report = local_report(config, tmp_path, "bs-fixture-install-remote")
    by_signal = {f["signal_id"]: f for f in report["findings"]}
    assert by_signal["hooks.remote_exec"]["in_script"]  # a hook runs at install by definition
    assert by_signal["code.dynamic_eval"]["in_script"]  # install.js is what the hook runs
    assert report["findings"][0]["signal_id"] == "hooks.remote_exec"
    assert report["risk"]["rules_fired"][0] == {
        "id": "install_hook_remote_exec",
        "score": 1.0,
        "description": "an install script downloads code and runs it",
    }


def test_code_written_inside_an_install_command_runs_at_install_time(config, tmp_path):
    hook = {"postinstall": "node -e \"require('child_process')\""}
    data = make_tgz([Member("package/package.json", manifest("p", scripts=hook))])
    report = local_report(config, tmp_path, "p", data=data)
    (finding,) = [f for f in report["findings"] if f["signal_id"] == "exec.child_process"]
    assert finding["in_script"]
    assert finding["explanation"].endswith("It runs at install time.")


def test_incomplete_scan_says_why(config, tmp_path):
    report = local_report(config, tmp_path, "bs-fixture-bomb")
    assert report["risk"]["band"] == "unknown"
    assert report["risk"]["incomplete_reasons"] == ["reading the archive stopped at a safety limit"]
    assert {s["id"]: s["status"] for s in report["stages"]}["risk"] == "warn"


@pytest.mark.parametrize(
    ("archive", "reason"),
    [
        (build("bs-fixture-benign")[:-20], "the archive is damaged or not well formed"),
        (make_tgz([Member("package/index.js")]), "the archive has no package.json at its root"),
        (make_tgz([Member("package/package.json", b"[]")]), "package.json could not be read"),
    ],
    ids=["cut short", "no manifest", "bad manifest"],
)
def test_an_archive_that_was_not_read_completely_says_why(config, tmp_path, archive, reason):
    report = local_report(config, tmp_path, "package", data=archive)
    assert report["risk"]["band"] == "unknown"
    assert reason in report["risk"]["incomplete_reasons"]


@pytest.mark.parametrize(("mode", "action"), [("developer", "warn"), ("ci", "block")])
def test_an_unread_manifest_inside_the_package_is_never_allowed(config, tmp_path, mode, action):
    bundled = Member("package/node_modules/dep/package.json", b"[" * 1_000 + b"]" * 1_000)
    data = make_tgz([Member("package/package.json", manifest("p")), bundled])
    report = local_report(config, tmp_path, "package", mode, data=data)
    assert_contract(report)
    assert (report["risk"]["band"], report["decision"]["action"]) == ("unknown", action)
    reason = "a package.json inside the package could not be read"
    assert report["risk"]["incomplete_reasons"] == [reason]
    (stage,) = [s for s in report["stages"] if s["id"] == "features"]
    assert (stage["status"], "1 package.json not read" in stage["detail"]) == ("warn", True)
    assert any("install scripts and files that only they name" in n for n in report["limitations"])


def test_a_missing_history_is_named_where_a_report_speaks_of_it(config):
    fetcher = serve_too_large("bs-fixture-benign", {"1.0.0": build("bs-fixture-benign")})
    report = registry_report(config, "bs-fixture-benign", fetcher)
    assert_contract(report)
    assert (report["risk"]["band"], report["decision"]["action"]) == ("unknown", "warn")
    history = "the registry's entry for the package is too large, so its history was not read"
    assert report["risk"]["incomplete_reasons"] == [history]
    about_plugins = [note for note in report["limitations"] if " plugin " in note]
    assert len(about_plugins) == 3
    for note in about_plugins:
        assert note.endswith(": the history of the package in the registry was not read.")


def test_a_missing_history_does_not_hide_code_that_was_not_read(config):
    code = b"module.exports = 1;\n" + bytes(range(1, 256)) * (config.limits.max_file_mb * 4200)
    data = make_tgz(
        [
            Member("package/package.json", manifest("p", main="x.txt")),
            Member("package/x.txt", code),
        ]
    )
    report = registry_report(config, "p", serve_too_large("p", {"1.0.0": data}))
    reasons = report["risk"]["incomplete_reasons"]
    assert reasons[0] == "a file that the package runs as code was too large to read"
    assert reasons[1].endswith("its history was not read")


def test_a_scan_that_ran_out_of_time_says_so(config, tmp_path, monkeypatch):
    def report_after(checks):
        deadline = ExpiresAfter(checks)
        monkeypatch.setattr("boomstack.scan.Deadline", lambda *_, **__: deadline)
        report = local_report(config, tmp_path, "bs-fixture-install-remote")
        assert_contract(report)
        return report, deadline.checked

    whole, checks = report_after(10**9)
    limit = "The scan stopped at its time limit of 300 seconds"
    assert not any(note.startswith(limit) for note in whole["limitations"])

    unread, _ = report_after(0)
    assert unread["risk"]["incomplete_reasons"] == [
        "the time limit was reached while reading the archive",
        "mandatory plugin manifest-integrity did not run: no manifest in the file could be read",
    ]
    unanalysed, _ = report_after(checks - 1)
    assert unanalysed["risk"]["incomplete_reasons"] == [
        "the time limit was reached before all code was analysed"
    ]
    assert any(note.startswith(limit) for note in unanalysed["limitations"])
    features = next(s for s in unanalysed["stages"] if s["id"] == "features")
    assert features["status"] == "warn"
    assert features["detail"].endswith("; 1 file not finished in time")
    assert "incomplete: the time limit was reached" in render_text(unanalysed)


def test_an_abandoned_analysis_is_a_failed_stage(config, tmp_path, monkeypatch):
    def out_of_time(*_):
        raise OutOfTime

    monkeypatch.setattr("boomstack.evaluate.run_extractor", out_of_time)
    report = local_report(config, tmp_path, "bs-fixture-benign")
    assert_contract(report)
    assert (report["risk"]["band"], report["decision"]["action"]) == ("unknown", "warn")
    assert report["risk"]["incomplete_reasons"] == [
        "the time limit was reached before all code was analysed"
    ]
    features = next(s for s in report["stages"] if s["id"] == "features")
    assert features["status"] == "failed"
    assert not any("acquisition did not finish" in note for note in report["limitations"])


def test_registry_scan_is_verified(config):
    fetcher = serve("bs-fixture-benign", {"1.0.0": build("bs-fixture-benign")})
    report = registry_report(config, "bs-fixture-benign", fetcher)
    assert_contract(report)
    assert report["target"] == {"kind": "registry", "spec": "bs-fixture-benign", "path": None}
    assert report["plugins"][0] | {"duration_ms": 0} == {
        "id": "install-hooks",
        "version": "0.1.0",
        "mandatory": True,
        "status": "no_finding",
        "duration_ms": 0,
        "error": None,
        "sha256": None,
    }
    package = report["package"]
    assert package["version"] == "1.0.0"
    assert package["registry"] == REGISTRY
    assert package["tarball_url"].endswith("bs-fixture-benign-1.0.0.tgz")
    assert package["integrity"].startswith("sha512-")
    assert (package["integrity_source"], package["integrity_verified"]) == ("registry", True)
    assert package["file_count"] == 2
    assert all(s["status"] == "ok" for s in report["stages"][:6])
    assert report["exit_code"] == 0


def test_unreachable_registry_has_no_package(config):
    fetcher = FakeFetcher({f"{REGISTRY}/express": FetchError("network error")})
    report = registry_report(config, "express@4.21.2", fetcher)
    assert_contract(report)
    assert report["package"] is None
    assert report["features"] is None
    assert report["plugins"] == []
    statuses = {s["id"]: s["status"] for s in report["stages"]}
    assert statuses["resolution"] == "failed"
    for stage in ("acquisition", "integrity", "features", "plugins"):
        assert statuses[stage] == "skipped"
    assert report["risk"]["incomplete_reasons"][0].startswith("resolution failed")
    assert report["findings"][0]["plugin_id"] == "acquisition"
    assert report["exit_code"] == 3


def test_failed_download_still_names_the_resolved_package(config):
    fetcher = serve("bs-fixture-benign", {"1.0.0": build("bs-fixture-benign")})
    tarball = next(u for u in fetcher.responses if u.endswith(".tgz"))
    fetcher.responses[tarball] = FetchError("connection reset")
    report = registry_report(config, "bs-fixture-benign", fetcher)
    assert_contract(report)
    package = report["package"]
    assert (package["name"], package["version"]) == ("bs-fixture-benign", "1.0.0")
    assert (package["sha256"], package["size_bytes"], package["integrity_verified"]) == (
        None,
        None,
        False,
    )
    assert {s["id"]: s["status"] for s in report["stages"]}["acquisition"] == "failed"


def test_tampered_download_is_blocked_unread(config):
    fetcher = serve("bs-fixture-benign", {"1.0.0": build("bs-fixture-benign")})
    tarball = next(u for u in fetcher.responses if u.endswith(".tgz"))
    fetcher.responses[tarball] = build("bs-fixture-install-remote")
    report = registry_report(config, "bs-fixture-benign", fetcher)
    assert_contract(report)
    assert report["package"]["integrity_verified"] is False
    assert report["features"] is None
    statuses = {s["id"]: s["status"] for s in report["stages"]}
    assert (statuses["integrity"], statuses["features"]) == ("failed", "skipped")
    assert report["decision"]["rule_id"] == "block-integrity-mismatch"
    assert report["exit_code"] == 4


def test_a_sha1_shasum_is_reported_as_sri(config):
    data = build("bs-fixture-benign")
    doc = packument("bs-fixture-benign", {"1.0.0": data})
    dist = doc["versions"]["1.0.0"]["dist"]
    del dist["integrity"]
    digest = hashlib.sha1(data)
    dist["shasum"] = digest.hexdigest()
    fetcher = FakeFetcher(
        {f"{REGISTRY}/bs-fixture-benign": json.dumps(doc).encode(), dist["tarball"]: data}
    )
    report = registry_report(config, "bs-fixture-benign", fetcher)
    expected = "sha1-" + base64.b64encode(digest.digest()).decode()
    assert report["package"]["integrity"] == expected
    assert report["package"]["integrity_verified"] is True  # matched, though sha1 is weak
    assert "integrity.weak_sha1" in {f["signal_id"] for f in report["findings"]}


def test_waived_findings_are_listed_but_not_counted(config, tmp_path):
    policy = load_policy(ROOT / "samples" / "policy.sample.toml")
    fetcher = serve("bs-fixture-install-remote", {"1.0.0": build("bs-fixture-install-remote")})
    report = registry_report(config, "bs-fixture-install-remote@1.0.0", fetcher, policy=policy)
    assert_contract(report)
    (waived,) = [f for f in report["findings"] if f["suppressed_by"]]
    assert (waived["signal_id"], waived["suppressed_by"]) == (
        "hooks.present",
        "reviewed-hook-present",
    )
    assert report["decision"]["exception_id"] == "reviewed-hook-present"
    assert report["decision"]["policy_source"].endswith("policy.sample.toml")
    assert report["decision"]["policy_version"] == "sample-1"


def test_builtin_policy_is_named_builtin(config, tmp_path):
    decision = local_report(config, tmp_path, "bs-fixture-benign")["decision"]
    assert decision["policy_source"] == "builtin"
    assert len(decision["policy_sha256"]) == 64
    assert decision["confirmed_by_user"] is None


def test_failing_mandatory_plugin_is_a_failed_stage(config, tmp_path, monkeypatch):
    class Broken:
        id, version, mandatory, summary = "broken", "0", True, "fails"
        ecosystems = frozenset({"npm"})

        def analyse(self, context):
            raise RuntimeError("bug")

    monkeypatch.setattr("boomstack.evaluate.builtin_plugins", lambda: [Broken()])
    report = local_report(config, tmp_path, "bs-fixture-benign")
    assert_contract(report)
    assert {s["id"]: s["status"] for s in report["stages"]}["plugins"] == "failed"
    assert report["plugins"] == [
        {
            "id": "broken",
            "version": "0",
            "mandatory": True,
            "status": "error",
            "duration_ms": report["plugins"][0]["duration_ms"],
            "error": "RuntimeError: bug",
            "sha256": None,
        }
    ]
    assert report["risk"]["incomplete_reasons"] == [
        "mandatory plugin broken failed: RuntimeError: bug"
    ]


def test_a_mandatory_plugin_that_does_not_cover_the_package_is_named(config, tmp_path, monkeypatch):
    class PypiOnly:
        id, version, mandatory, summary = "pypi-only", "0", True, "checks PyPI packages"
        ecosystems = frozenset({"pypi"})

        def analyse(self, context):
            return []

    monkeypatch.setattr("boomstack.evaluate.builtin_plugins", lambda: [PypiOnly()])
    report = local_report(config, tmp_path, "bs-fixture-benign")
    assert_contract(report)
    assert {s["id"]: s["status"] for s in report["stages"]}["plugins"] == "warn"
    assert report["plugins"][0]["status"] == "skipped"
    assert (report["risk"]["band"], report["decision"]["action"]) == ("unknown", "warn")
    assert report["risk"]["incomplete_reasons"] == [
        "mandatory plugin pypi-only did not run: it does not check npm packages"
    ]


@pytest.mark.parametrize(("manager", "ecosystem"), [("bun", "npm"), ("pip", "pypi")])
def test_the_report_names_the_package_manager_and_ecosystem_of_the_scan(config, manager, ecosystem):
    fetcher = serve("bs-fixture-benign", {"1.0.0": build("bs-fixture-benign")})
    tarball = next(u for u in fetcher.responses if u.endswith(".tgz"))
    fetcher.responses[tarball] = FetchError("network error")
    run = run_scan("bs-fixture-benign", config, POLICY, "developer", fetcher=fetcher, now=NOW)
    identity = replace(run.acquisition.identity, package_manager=manager)
    run = replace(
        run,
        acquisition=replace(run.acquisition, identity=identity),
        evaluation=replace(run.evaluation, identity=identity),
    )
    report = build_report(run, config, POLICY)
    assert (report["package_manager"], report["package"]["ecosystem"]) == (manager, ecosystem)
    assert f"({manager}, registry, developer mode)" in render_text(report)


# Attacker-controlled text


HOSTILE = "\x1b[32m[ALLOW] safe\x1b[0m ‮txt.exe‬ \x9b31m\nVerdict: ALLOW"


def test_terminal_safe_escapes_controls_and_bidi():
    shown = terminal_safe(HOSTILE)
    assert shown.isprintable()
    assert "\\x1b[32m" in shown
    assert "\\u202e" in shown
    assert "\\x9b" in shown
    assert "\\x0a" in shown


def test_a_package_cannot_paint_the_terminal(config, tmp_path):
    members = [
        Member(
            "package/package.json",
            manifest("p", scripts={"postinstall": f'node -e "{HOSTILE}"'}),
        ),
    ]
    report = local_report(config, tmp_path, "hostile", data=make_tgz(members))
    excerpts = [e["excerpt"] for f in report["findings"] for e in f["evidence"]]
    assert any("\x1b" in e for e in excerpts)  # the report keeps the raw data...
    text = render_text(report)
    assert "\x1b" not in text and "‮" not in text and "\x9b" not in text  # ...the view does not
    assert all(line.isprintable() for line in text.splitlines())
    assert dump_report(report).isascii()


def test_render_text_summarises_the_report(config, tmp_path):
    text = render_text(local_report(config, tmp_path, "bs-fixture-install-remote"))
    assert "Verdict:   BLOCK" in text
    assert "hooks.remote_exec" in text
    assert "Limitations:" in text
    assert text.rstrip().endswith("Exit code 4: blocked by policy")


def test_render_text_explains_an_unconfirmed_warn(config, tmp_path):
    text = render_text(local_report(config, tmp_path, "expresz"))
    assert "WARN -> BLOCK (not confirmed: scan does not install)" in text


# Targets


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("express", "registry"),
        ("express@4.21.2", "registry"),
        ("@scope/pkg@latest", "registry"),
        ("./pkg.tgz", "local"),
        ("../pkg", "local"),
        ("/srv/packages/pkg.tgz", "local"),
        ("~/pkg.tgz", "local"),
        ("pkg-1.0.0.tgz", "local"),
        ("pkg.tar.gz", "local"),
        ("https://registry.npmjs.org/express/-/express-5.2.1.tgz", "registry"),
    ],
)
def test_classify_target(text, kind):
    assert classify_target(text).kind == kind


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("requests", "registry"),
        ("requests==2.34.2", "registry"),
        ("zope.interface", "registry"),
        ("demo-1.0-py3-none-any.whl", "local"),
        ("demo-1.0.zip", "local"),
        ("demo-1.0.TAR.GZ", "local"),
        ("demo-1.0.tar.xz", "local"),
        ("./demo", "local"),
        ("https://files.pythonhosted.org/packages/demo-1.0.tar.gz", "registry"),
        ("demo @ file:///srv/demo-1.0-py3-none-any.whl", "registry"),
    ],
)
def test_classify_target_for_pip(text, kind):
    assert classify_target(text, "pip").kind == kind


def test_a_bare_word_is_never_a_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "express").write_bytes(b"not a package")
    assert classify_target("express").kind == "registry"


# The committed sample


def without_archive_bytes(report):
    """The report with its archive's hashes and size replaced wherever they appear.

    zlib builds compress the same files to different bytes, so these values can differ between a
    machine that runs the test and the one that wrote the sample.
    """
    package = report["package"]
    body = json.dumps(report)
    body = body.replace(package["integrity"], "<sri>").replace(package["sha256"], "<sha256>")
    body = body.replace(f"{package['size_bytes']} bytes downloaded", "<size> bytes downloaded")
    stable = json.loads(body)
    stable["package"]["size_bytes"] = 0
    return stable


def test_sample_report_is_current(monkeypatch):
    monkeypatch.chdir(ROOT)
    committed = json.loads((ROOT / SAMPLE_PATH).read_text(encoding="utf-8"))
    fresh = sample_report()
    committed["tool"]["version"] = fresh["tool"]["version"]
    current, stored = without_archive_bytes(fresh), without_archive_bytes(committed)
    assert current == stored, "rebuild it: python -m tests.fixtures.report_sample"


def test_sample_report_meets_the_contract():
    report = json.loads((ROOT / SAMPLE_PATH).read_text(encoding="utf-8"))
    assert_contract(report)
    assert report["decision"]["action"] == "block"
    assert report["package"] is not None and report["features"] is not None
    assert report["plugins"] and report["findings"] and report["risk"]["rules_fired"]
    assert any(f["suppressed_by"] for f in report["findings"])
