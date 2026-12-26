"""The audit log: one event per run, appended, with no package contents or secrets in it."""

import json
import os
import stat

import pytest
from click.testing import CliRunner

from boomstack import audit, cli, commands, scan
from boomstack.ecosystems.errors import SpecError
from tests.conftest import serve
from tests.fixtures.build_fixtures import Member, build, make_tgz, manifest, text
from tests.unit.test_tree_report import scanned, tree


@pytest.fixture
def runner():
    return CliRunner()


@pytest.fixture(autouse=True)
def no_ci_env(monkeypatch):
    monkeypatch.delenv("CI", raising=False)


def tarball(tmp_path, name):
    path = tmp_path / f"{name}.tgz"
    path.write_bytes(build(name))
    return str(path)


def events(path):
    return [json.loads(line) for line in path.read_bytes().decode("ascii").splitlines()]


def test_a_scan_appends_one_event_that_matches_the_report(runner, tmp_path, audit_log):
    result = runner.invoke(
        cli.main, ["scan", tarball(tmp_path, "bs-fixture-install-remote"), "--json"]
    )
    report = json.loads(result.stdout)
    [event] = events(audit_log)

    assert event["schema"] == "boomstack.audit/v2"
    assert event["exit_code"] == report["exit_code"] == result.exit_code == 4
    assert event["decision"]["action"] == "block"
    assert event["package_manager"] == report["package_manager"] == "npm"
    assert event["decision"]["policy_sha256"] == report["decision"]["policy_sha256"]
    assert event["package"]["sha256"] == report["package"]["sha256"]
    assert event["risk"]["rules_fired"] == [r["id"] for r in report["risk"]["rules_fired"]]
    assert {f["signal_id"] for f in event["findings"]} == {
        f["signal_id"] for f in report["findings"]
    }
    [stage] = [s for s in report["stages"] if s["id"] == "audit"]
    assert stage["status"] == "ok"
    assert event["event_id"] in stage["detail"]


def test_the_text_report_says_where_the_event_went(runner, tmp_path):
    result = runner.invoke(cli.main, ["scan", tarball(tmp_path, "bs-fixture-benign")])
    assert "Audit:     event " in result.stdout
    assert "appended to ~/.boomstack/events.log" in result.stdout


def test_events_are_appended_and_earlier_lines_kept(runner, tmp_path, audit_log):
    audit_log.parent.mkdir(parents=True)
    audit_log.write_bytes(b'{"event":"older format line"}\n')
    path = tarball(tmp_path, "bs-fixture-benign")
    runner.invoke(cli.main, ["scan", path])
    runner.invoke(cli.main, ["scan", path])

    lines = audit_log.read_bytes().split(b"\n")
    assert lines[0] == b'{"event":"older format line"}'
    assert len(events(audit_log)) == 3
    assert len({e.get("event_id") for e in events(audit_log)[1:]}) == 2


def test_lines_end_with_a_bare_newline_on_every_os(runner, tmp_path, audit_log):
    runner.invoke(cli.main, ["scan", tarball(tmp_path, "bs-fixture-benign")])
    assert audit_log.read_bytes().endswith(b"}\n")
    assert b"\r" not in audit_log.read_bytes()


def test_no_excerpt_or_explanation_reaches_the_log(runner, tmp_path, audit_log):
    result = runner.invoke(
        cli.main, ["scan", tarball(tmp_path, "bs-fixture-install-remote"), "--json"]
    )
    report = json.loads(result.stdout)
    logged = audit_log.read_text(encoding="ascii")

    excerpts = [e["excerpt"] for f in report["findings"] for e in f["evidence"] if e["excerpt"]]
    assert excerpts
    for excerpt in excerpts:
        assert json.dumps(excerpt)[1:-1] not in logged
    for finding in report["findings"]:
        assert finding["explanation"] not in logged
    assert "curl" not in logged
    assert "192.0.2.1" not in logged


def test_environment_values_never_reach_the_log(runner, tmp_path, audit_log, monkeypatch):
    monkeypatch.setenv("NPM_TOKEN", "npm_secretvalue1234567890")
    runner.invoke(cli.main, ["scan", tarball(tmp_path, "bs-fixture-install-remote")])
    assert "npm_secretvalue1234567890" not in audit_log.read_text(encoding="ascii")


def test_a_hostile_file_path_stays_one_capped_escaped_line(runner, tmp_path, audit_log):
    # Archive paths are chosen by the package author and reach the log as finding locations.
    hostile = 'evil\n{"schema":"boomstack.audit/v2","forged":true}\x1b[2J\N{RIGHT-TO-LEFT OVERRIDE}'
    hostile += "x" * 5000 + ".js"
    path = tmp_path / "hostile.tgz"
    path.write_bytes(
        make_tgz(
            [
                Member("package/package.json", manifest("bs-hostile", main=hostile)),
                Member(f"package/{hostile}", text("eval(process.argv[2]);\n")),
            ]
        )
    )
    runner.invoke(cli.main, ["scan", str(path)])

    raw = audit_log.read_bytes()
    assert raw.count(b"\n") == 1
    assert b"\x1b" not in raw
    assert all(byte < 0x80 for byte in raw)
    [event] = events(audit_log)
    assert "forged" not in event
    [location] = [f["location"] for f in event["findings"] if f["signal_id"] == "code.dynamic_eval"]
    assert location.startswith("package/evil\n")
    assert len(location) == 303


def test_a_failed_write_is_reported_but_keeps_the_decision(runner, tmp_path, monkeypatch):
    blocker = tmp_path / "not-a-folder"
    blocker.write_bytes(b"")
    monkeypatch.setattr(audit, "default_log_path", lambda: blocker / "events.log")

    result = runner.invoke(
        cli.main, ["scan", tarball(tmp_path, "bs-fixture-install-remote"), "--json"]
    )
    assert result.exit_code == 4
    assert "could not write the audit event" in result.stderr
    report = json.loads(result.stdout)
    [stage] = [s for s in report["stages"] if s["id"] == "audit"]
    assert stage["status"] == "failed"
    assert any("No audit event was written" in note for note in report["limitations"])


def test_a_usage_error_is_logged_with_its_type_only(runner, audit_log):
    result = runner.invoke(cli.main, ["scan", "express@^4.0.0-secret-marker"])
    assert result.exit_code == 2
    [event] = events(audit_log)
    assert event["exit_code"] == 2
    assert event["error"] == "SpecError"
    assert event["mode"] == "developer"
    assert event["package_manager"] == "npm"
    assert "message" not in event
    # The target is kept so an auditor can see what was refused, but no error message is.
    assert set(event) == {
        "schema",
        "event_id",
        "timestamp",
        "tool",
        "command",
        "mode",
        "package_manager",
        "target",
        "error",
        "exit_code",
    }


def test_an_internal_error_is_logged(runner, audit_log, monkeypatch):
    def broken(*args, **kwargs):
        raise KeyError("secret detail")

    monkeypatch.setattr(commands, "run_scan", broken)
    result = runner.invoke(cli.main, ["scan", "express"])
    assert result.exit_code == 1
    [event] = events(audit_log)
    assert event["error"] == "KeyError"
    assert "secret detail" not in audit_log.read_text(encoding="ascii")


@pytest.mark.parametrize("command", [["scan"], ["install", "npm"]])
@pytest.mark.parametrize(
    ("error", "exit_code"),
    [(KeyboardInterrupt(), 1), (SpecError("bad", "invalid"), 2), (KeyError("bug"), 1)],
)
def test_a_run_without_a_report_still_names_the_package_manager(
    runner, audit_log, monkeypatch, command, error, exit_code
):
    def stopped(*args, **kwargs):
        raise error

    monkeypatch.setattr(commands, "run_scan", stopped)
    result = runner.invoke(cli.main, [*command, "express"])
    assert result.exit_code == exit_code
    [event] = events(audit_log)
    assert (event["command"], event["package_manager"]) == (command[0], "npm")


@pytest.mark.parametrize("command", [["scan"], ["install", "npm"]])
def test_an_unwritable_report_file_still_names_the_package_manager(
    runner, tmp_path, audit_log, monkeypatch, command
):
    fetcher = serve("bs-fixture-benign", {"1.0.0": build("bs-fixture-benign")})
    monkeypatch.setattr(scan, "RequestsFetcher", lambda *args, **kwargs: fetcher)
    missing = tmp_path / "missing" / "report.json"
    result = runner.invoke(
        cli.main, [*command, "bs-fixture-benign@1.0.0", "--json-out", str(missing)]
    )
    assert result.exit_code == 2
    [event] = events(audit_log)
    assert event["error"] == "FileNotFoundError"
    assert event["package_manager"] == "npm"


def test_a_refused_install_names_the_package_manager(runner, tmp_path, audit_log):
    path = tarball(tmp_path, "bs-fixture-benign")
    assert runner.invoke(cli.main, ["install", "npm", path]).exit_code == 2
    [event] = events(audit_log)
    assert (event["error"], event["package_manager"]) == ("InstallError", "npm")


def loose_log(tmp_path):
    """A log folder and file that an older version, or a looser umask, left readable by others."""
    folder = tmp_path / ".boomstack"
    folder.mkdir()
    log = folder / "events.log"
    log.write_bytes(b"")
    folder.chmod(0o755)
    log.chmod(0o644)
    return folder, log


def test_an_existing_log_is_made_private_before_anything_is_written(tmp_path, monkeypatch):
    _, log = loose_log(tmp_path)
    calls = []
    # Recorded rather than applied, so the test means the same on Windows, which has no modes.
    monkeypatch.setattr(audit, "_POSIX_MODES", True)
    monkeypatch.setattr(audit.os, "chmod", lambda path, mode: calls.append(("folder", mode)))

    def fchmod(descriptor, mode):
        assert log.read_bytes() == b""
        calls.append(("log", mode))

    monkeypatch.setattr(audit.os, "fchmod", fchmod, raising=False)
    audit.append({"schema": audit.SCHEMA}, log)
    assert calls == [("folder", 0o700), ("log", 0o600)]
    assert log.read_bytes() == b'{"schema":"boomstack.audit/v2"}\n'


@pytest.mark.skipif(os.name == "nt", reason="Windows has no POSIX modes")
def test_the_log_and_its_folder_end_up_private_on_disk(tmp_path):
    folder, log = loose_log(tmp_path)
    audit.append({"schema": audit.SCHEMA}, log)
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert stat.S_IMODE(log.stat().st_mode) == 0o600


def test_an_install_records_every_package_and_its_decision():
    finding = {
        **{"signal_id": "code.remote_code", "severity": "high", "counted": True},
        **{"explanation": "it downloads code", "evidence": [{"excerpt": "exec(urlopen(u))"}]},
    }
    risk = {"rules_fired": [{"id": "R-1", "score": 0.9, "description": "why"}]}
    one = scanned("one", "block", 0.9, findings=[finding], risk=risk)
    report = tree(scanned("app"), one, kept=("old",))
    event = audit.report_event(report, "id")
    assert event["dependencies"] == [
        {
            "name": "one",
            "version": "1.0",
            "sha256": "0" * 64,
            "action": "block",
            "rule_id": "rule-for-one",
            "exception_id": None,
            "score": 0.9,
            "band": "low",
            "complete": True,
            "rules_fired": ["R-1"],
            "signals": ["code.remote_code"],
        }
    ]
    assert event["already_installed"] == ["old"]
    assert event["decision"]["decided_by"] == {"name": "one", "version": "1.0"}
    line = json.dumps(event)
    assert finding["evidence"][0]["excerpt"] not in line
    assert finding["explanation"] not in line
