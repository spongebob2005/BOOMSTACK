"""What a scan makes of each harmless Python package, from the file to the decision."""

import pytest

from boomstack.plugins.builtin import code_behaviour, install_hooks
from boomstack.policy.engine import load_policy
from boomstack.report import build_report, render_text
from boomstack.scan import run_scan
from tests.fixtures.python_packages import FIXTURES, TARGET

POLICY = load_policy()


@pytest.fixture
def scan(config, tmp_path):
    def run(name, mode="developer"):
        file, data = FIXTURES[name]
        path = tmp_path / file
        path.write_bytes(data)
        result = run_scan(str(path), config, POLICY, mode, package_manager="pip", python=TARGET)
        return build_report(result, config, POLICY)

    return run


def found(report):
    return {f["signal_id"]: f for f in report["findings"]}


@pytest.mark.parametrize(
    ("name", "action", "signals"),
    [
        ("plain", "allow", {"fs.access"}),
        ("plain-source", "allow", {"hooks.runs_python"}),
        ("downloads-on-import", "warn", {"code.remote_code"}),
        ("downloads-in-setup", "block", {"code.remote_code", "exec.remote_command"}),
        ("fetches-in-setup", "warn", {"exec.child_process", "net.outbound"}),
        ("downloads-at-start", "block", {"code.remote_code", "startup.runs_code"}),
        ("hides-a-name", "warn", {"obf.identifier_mangling"}),
        ("hides-a-payload", "warn", {"obf.base64_payload", "code.dynamic_eval"}),
        ("hides-text", "allow", {"obf.byte_string"}),
        ("hides-in-setup", "block", {"obf.base64_payload"}),
        ("hides-at-start", "block", {"obf.base64_payload", "startup.runs_code"}),
        ("names-at-run-time", "allow", {"code.dynamic_name"}),
        ("sends-in-setup", "warn", {"net.outbound", "env.read"}),
        ("starts-programs-in-setup", "allow", {"exec.child_process"}),
        ("opens-a-shell-in-setup", "block", {"exec.remote_shell"}),
        ("hides-a-command-in-setup", "block", {"exec.hidden_command"}),
        ("sends-to-a-collector", "warn", {"net.capture_address"}),
        ("starts-with-python", "allow", {"startup.runs_code"}),
        ("start-file-elsewhere", "allow", {"startup.unused_file"}),
        ("unreadable-in-setup", "block", {"hooks.runs_unreadable", "code.compiled"}),
        ("unreadable-at-start", "block", {"startup.runs_unreadable", "code.compiled"}),
        ("native-in-setup", "allow", {"hooks.runs_native"}),
        ("native-at-start", "allow", {"startup.runs_native"}),
        ("needs-a-download", "warn", {"hooks.downloads_requirement"}),
        ("replaces-a-command", "warn", {"files.replaces_other"}),
        ("replaces-a-module", "warn", {"files.replaces_other"}),
        ("hidden-stream", "warn", {"files.hidden"}),
        ("loaded-by-pytest", "allow", {"startup.tool_plugin"}),
        ("compiled-only", "warn", {"code.compiled"}),
        ("compiled-instead", "warn", {"code.compiled"}),
        ("compiled-copy", "allow", {"code.compiled_copy"}),
        ("modules-in-a-zip", "warn", {"code.archived"}),
        ("document-in-a-zip", "allow", {"code.not_analysed"}),
        ("loads-a-pickle", "warn", {"obf.base64_payload", "code.dynamic_eval"}),
        ("loads-its-own-pickle", "allow", {"code.dynamic_eval"}),
        ("other-language", "allow", {"code.not_analysed"}),
        ("broken", "allow", {"code.parse_errors"}),
        ("odd-encoding", "warn", {"code.unread_encoding"}),
        ("unread-settings", "warn", set()),
        ("names-a-startup-file", "warn", {"fs.startup_file"}),
        ("built-by-another-tool", "allow", {"hooks.runs_other_build"}),
        ("fetches-in-another-tool", "warn", {"hooks.runs_other_build", "net.outbound"}),
        ("downloads-in-another-tool", "block", {"hooks.runs_other_build", "code.remote_code"}),
        ("brings-a-repository", "warn", {"hooks.repository_settings", "hooks.runs_python"}),
        ("capabilities", "allow", {"exec.remote_command", "fs.sensitive_path", "os.fingerprint"}),
        ("sends-variables-on-import", "warn", {"secrets.at_import", "secrets.token_variable"}),
        ("reads-logins-when-called", "allow", {"secrets.credentials"}),
        ("uses-a-token", "allow", {"secrets.token_variable"}),
        ("steals-logins-in-setup", "block", {"secrets.credentials"}),
        ("persists-in-setup", "warn", {"persist.autostart", "persist.agent_settings"}),
        ("needs-elsewhere", "warn", {"deps.remote_address", "deps.repository_address"}),
        ("needs-an-imitation", "allow", {"deps.lookalike_name"}),
        ("two-versions", "warn", {"manifest.copies_differ"}),
        (
            "changed-after-the-build",
            "warn",
            {"manifest.files_altered", "manifest.files_unlisted", "manifest.files_missing"},
        ),
    ],
)
def test_every_fixture_has_the_expected_outcome(scan, name, action, signals):
    report = scan(name)
    assert signals <= set(found(report))
    assert report["decision"]["action"] == action


def test_every_signal_for_python_has_a_fixture(scan):
    raised = {signal for name in FIXTURES for signal in found(scan(name))}
    of_npm = {
        *("hooks.present", "hooks.implicit_node_gyp", "hooks.runs_js", "hooks.runs_script"),
        *("hooks.network_fetch", "hooks.remote_exec", "hooks.inline_eval"),
        *("hooks.encoded_payload", "hooks.sensitive_path", "hooks.reads_secrets"),
        *("hooks.ip_literal", "hooks.runs_external"),
        "code.received_code",
    }
    signals = {
        *code_behaviour._SIGNALS,
        *(signal for signal, *_ in code_behaviour._UNREAD_SIGNALS.values()),
        *(signal for signal, *_ in install_hooks._SIGNALS.values()),
        *(signal for signal, *_ in install_hooks._START_SIGNALS.values()),
        install_hooks._START_FILE_ELSEWHERE[0],
    }
    assert signals - of_npm <= raised


@pytest.mark.parametrize(
    ("name", "in_script", "at_start", "tag"),
    [
        ("downloads-in-setup", True, False, "[runs at install]"),
        ("downloads-at-start", False, True, "[runs whenever Python starts]"),
        ("downloads-on-import", False, False, None),
    ],
)
def test_the_report_says_when_the_code_runs(scan, name, in_script, at_start, tag):
    report = scan(name)
    finding = found(report)["code.remote_code"]
    assert (finding["in_script"], finding["at_start"]) == (in_script, at_start)
    line = next(li for li in render_text(report).splitlines() if "code.remote_code  " in li)
    assert (tag in line) if tag else ("runs" not in line)
    assert ("It runs" in finding["explanation"]) is bool(tag)


@pytest.mark.parametrize(
    ("name", "rule"),
    [
        ("hides-in-setup", "build_runs_hidden_code"),
        ("hides-at-start", "startup_runs_hidden_code"),
    ],
)
def test_hidden_code_that_runs_by_itself_fires_a_rule(scan, name, rule):
    rules = {r["id"]: r["description"] for r in scan(name)["risk"]["rules_fired"]}
    assert rule in rules
    assert ("setup.py" if name == "hides-in-setup" else "demo.pth") in rules[rule]


@pytest.mark.parametrize(
    ("name", "reason", "note", "detail"),
    [
        (
            "odd-encoding",
            "a file names an encoding that is not read",
            "1 Python file names an encoding that is not read",
            "1 file in an encoding that is not read",
        ),
        (
            "unread-settings",
            "a file with build settings inside the package could not be read",
            "1 file with build settings inside the package could not be read",
            "1 file with build settings not read",
        ),
    ],
)
@pytest.mark.parametrize(("mode", "action"), [("developer", "warn"), ("ci", "block")])
def test_code_that_cannot_be_read_leaves_the_scan_incomplete(
    scan, name, reason, note, detail, mode, action
):
    report = scan(name, mode)
    assert (report["risk"]["band"], report["risk"]["complete"]) == ("unknown", False)
    assert reason in report["risk"]["incomplete_reasons"]
    assert any(note in text for text in report["limitations"])
    assert "package.json" not in str(report)
    assert report["decision"]["action"] == action
    stage = next(s for s in report["stages"] if s["id"] == "features")
    assert stage["status"] == "warn"
    assert stage["detail"].endswith(detail)


def test_a_complete_scan_says_what_was_analysed_and_has_no_features(scan):
    report = scan("plain")
    assert (report["risk"]["band"], report["risk"]["complete"]) == ("low", True)
    assert report["features"] is None  # they are defined for JavaScript only
    stage = next(s for s in report["stages"] if s["id"] == "features")
    assert (stage["status"], stage["detail"]) == ("ok", "1 Python file analysed")
