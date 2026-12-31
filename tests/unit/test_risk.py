from dataclasses import replace

import pytest

from boomstack.models import Evidence, PackageIdentity, PluginFinding, Severity
from boomstack.risk.engine import AGGREGATION, CAPABILITY_GROUP, assess, band_for
from boomstack.risk.rules import evidence_files, fired_rules

ID = PackageIdentity("npm", "p", "1.0.0", "https://registry.npmjs.org")


def finding(signal, severity, confidence=1.0, location="package/a.js:1"):
    return PluginFinding(
        "test", "1", "finding", signal, severity, confidence, (Evidence("file", location),)
    )


def run(config, findings, complete=True, install_time_files=frozenset()):
    return assess(
        ID, findings, config.risk, complete=complete, install_time_files=install_time_files
    )


def test_no_findings_is_low(config):
    result = run(config, [])
    assert (result.risk_index, result.band, result.components.s_ml) == (0.0, "low", None)
    assert result.aggregation == AGGREGATION


def test_noisy_or_across_groups_by_hand(config):
    # hooks: medium 0.30; obf: high 0.55 x 0.9 = 0.495; s = 1 - 0.70 x 0.505 = 0.6465
    result = run(
        config,
        [
            finding("hooks.runs_js", Severity.MEDIUM),
            finding("obf.base64_payload", Severity.HIGH, 0.9),
        ],
    )
    assert result.risk_index == pytest.approx(0.6465)
    assert result.band == "high"
    assert result.family_scores == {"hooks": 0.3, "obf": 0.495}


def test_only_the_strongest_signal_per_group_counts(config):
    # net.ip_literal (0.55) and net.outbound (0.10) are one group: s = 0.55, not 0.595
    result = run(
        config, [finding("net.ip_literal", Severity.HIGH), finding("net.outbound", Severity.LOW)]
    )
    assert result.risk_index == pytest.approx(0.55)


def test_capability_families_count_as_one_group(config):
    findings = [
        finding("exec.child_process", Severity.LOW),
        finding("net.outbound", Severity.LOW),
        finding("os.fingerprint", Severity.LOW),
        finding("env.read", Severity.LOW),
        finding("secrets.credentials", Severity.LOW),
        finding("persist.autostart", Severity.LOW),
    ]
    result = run(config, findings)
    assert result.risk_index == pytest.approx(0.10)
    assert set(result.family_scores) == {CAPABILITY_GROUP}


def test_info_findings_add_nothing(config):
    result = run(
        config, [finding("fs.access", Severity.INFO), finding("analysis.truncated", Severity.INFO)]
    )
    assert result.risk_index == 0.0


@pytest.mark.parametrize(
    ("index", "complete", "band"),
    [
        (0.0, True, "low"),
        (0.19, True, "low"),
        (0.20, True, "medium"),
        (0.40, True, "high"),
        (0.75, True, "critical"),
        (0.10, False, "unknown"),
        (0.74, False, "unknown"),
        (0.80, False, "critical"),
    ],
)
def test_bands(config, index, complete, band):
    assert band_for(index, config.risk, complete) == band


def test_incomplete_scan_is_never_low_and_says_why(config):
    result = run(config, [], complete=False)
    assert result.band == "unknown"
    assert any("incomplete" in r for r in result.reasons)


def test_rules_act_as_floors_and_are_listed_first(config):
    result = run(config, [finding("hooks.remote_exec", Severity.CRITICAL, 0.9)])
    assert result.rules_fired == ("install_hook_remote_exec",)
    assert result.components.s_rule == 1.0
    assert result.risk_index == 1.0
    assert result.reasons[0].startswith("rule install_hook_remote_exec")


@pytest.mark.parametrize(
    ("signal", "rule"),
    [
        ("integrity.missing", "integrity_missing"),
        ("integrity.mismatch", "integrity_mismatch"),
        ("archive.path_traversal", "archive_path_traversal"),
    ],
)
def test_single_signal_rules(config, signal, rule):
    assert [
        h.rule_id for h in fired_rules([finding(signal, Severity.HIGH)], config.risk.rule_scores)
    ] == [rule]


def test_obfuscated_install_time_code_rule_needs_an_install_time_file(config):
    findings = [
        finding("hooks.runs_js", Severity.MEDIUM, location="package/install.js"),
        finding("obf.identifier_mangling", Severity.HIGH, location="package/lib/x.js:3"),
    ]
    scores = config.risk.rule_scores
    assert fired_rules(findings, scores, frozenset({"package/install.js"})) == []
    hits = fired_rules(findings, scores, frozenset({"package/install.js", "package/lib/x.js"}))
    assert [h.rule_id for h in hits] == ["install_hook_runs_obfuscated_js"]
    # Loading crypto is not hidden code.
    crypto = [
        findings[0],
        finding("obf.crypto_or_compression", Severity.LOW, location="package/install.js:1"),
    ]
    assert fired_rules(crypto, scores, frozenset({"package/install.js"})) == []


@pytest.mark.parametrize(
    ("mark", "rule"),
    [("in_script", "build_runs_hidden_code"), ("at_start", "startup_runs_hidden_code")],
)
def test_hidden_python_code_that_runs_by_itself(config, mark, rule):
    def fired(*signals, build="hooks.runs_python", **marks):
        findings = [finding(build, Severity.INFO, location="demo/setup.py")]
        for signal, path in signals:
            item = finding(signal, Severity.MEDIUM, location=f"{path}:3")
            findings.append(replace(item, **(marks or {mark: True})))
        hits = fired_rules(findings, config.risk.rule_scores, frozenset({"a.py"}))
        return {h.rule_id for h in hits} - {"encoded_eval_same_file"}

    payload, dynamic = ("obf.base64_payload", "a.py"), ("code.dynamic_eval", "a.py")
    assert fired(payload, dynamic) == {rule}
    assert fired(("obf.identifier_mangling", "a.py")) == {rule}
    assert fired(("obf.byte_string", "a.py")) == {rule}
    # Ordinary in the code of builds
    assert fired(payload) == set()
    assert fired(dynamic) == set()
    assert fired(payload, ("code.dynamic_eval", "b.py")) == set()
    assert fired(("obf.crypto_or_compression", "a.py")) == set()
    # The file runs, but not this part of it.
    assert fired(payload, dynamic, in_script=False) == set()


@pytest.mark.parametrize("built_by", ["hooks.runs_python", "hooks.runs_other_build"])
def test_network_use_by_itself_is_never_only_logged_in_python(config, built_by):
    network = finding("net.outbound", Severity.MEDIUM, location="demo/a.py:3")
    build = finding(built_by, Severity.INFO, location="demo/setup.py")
    at_build, at_start = replace(network, in_script=True), replace(network, at_start=True)
    for findings in ([build, at_build], [at_start]):
        result = run(config, findings)
        assert result.rules_fired == ("build_or_startup_uses_network",)
        assert result.band == "high"
    for findings in ([build, network], [at_build]):  # called by nobody, and npm
        assert run(config, findings).rules_fired == ()


def test_a_build_that_names_a_startup_file_is_never_only_logged(config):
    named = finding("fs.startup_file", Severity.MEDIUM, location="demo/setup.py:3")
    build = finding("hooks.runs_python", Severity.INFO, location="demo/setup.py")
    result = run(config, [build, replace(named, in_script=True)])
    assert result.rules_fired == ("build_names_startup_file",)
    assert result.band == "high"
    for marks in ({}, {"at_start": True}):
        assert run(config, [build, replace(named, **marks)]).rules_fired == ()


@pytest.mark.parametrize("marks", [{"in_script": True}, {"at_start": True}])
@pytest.mark.parametrize(
    ("signal", "fires"),
    [
        ("secrets.credentials", True),
        ("secrets.all_variables", True),
        ("secrets.several_services", True),
        ("secrets.token_variable", False),
        ("secrets.spread", False),
        ("persist.autostart", False),
        ("persist.agent_settings", False),
    ],
)
def test_code_that_runs_by_itself_and_can_send_secrets_is_blocked(config, signal, fires, marks):
    item = finding(signal, Severity.HIGH)
    result = run(config, [replace(item, **marks)])
    assert result.rules_fired == (("install_or_startup_sends_secrets",) if fires else ())
    assert result.band == ("critical" if fires else "high")
    assert run(config, [item]).rules_fired == ()


def test_code_that_can_send_secrets_at_import_is_a_warning(config):
    item = finding("secrets.at_import", Severity.MEDIUM)
    result = run(config, [item])
    assert result.rules_fired == ("import_sends_secrets",)
    assert result.band == "high"
    assert result.risk_index == pytest.approx(0.4)  # where the warnings start


def test_the_rule_about_secrets_names_the_places(config):
    item = replace(
        finding("secrets.credentials", Severity.HIGH, location="package/a.js:7"), in_script=True
    )
    script = Evidence("manifest_field", "package/package.json", "curl")
    result = run(config, [replace(item, evidence=(*item.evidence, script))])
    assert result.reasons[0].endswith(": package/a.js, package/package.json")


def test_encoded_eval_rule_needs_the_same_file(config):
    scores = config.risk.rule_scores
    apart = [
        finding("obf.base64_payload", Severity.LOW, location="package/a.js:1"),
        finding("code.dynamic_eval", Severity.LOW, location="package/b.js:9"),
    ]
    assert fired_rules(apart, scores) == []
    together = [apart[0], finding("code.dynamic_eval", Severity.LOW, location="package/a.js:9")]
    assert [h.rule_id for h in fired_rules(together, scores)] == ["encoded_eval_same_file"]


def test_findings_are_ordered_by_contribution_then_signal_then_location(config):
    findings = [
        finding("net.outbound", Severity.LOW, location="package/b.js:1"),
        finding("hooks.present", Severity.LOW, location="package/package.json:3"),
        finding("obf.base64_payload", Severity.HIGH),
        finding("net.outbound", Severity.LOW, location="package/a.js:1"),
    ]
    order = [(f.signal_id, f.evidence[0].location) for f in run(config, findings).findings]
    assert order == [
        ("obf.base64_payload", "package/a.js:1"),
        ("hooks.present", "package/package.json:3"),
        ("net.outbound", "package/a.js:1"),
        ("net.outbound", "package/b.js:1"),
    ]
    assert run(config, list(reversed(findings))).findings == run(config, findings).findings


def test_status_other_than_finding_is_ignored(config):
    error = PluginFinding("x", "1", "error", explanation="boom")
    assert run(config, [error]).findings == ()


def test_evidence_files_drop_line_numbers():
    f = PluginFinding(
        "x",
        "1",
        "finding",
        "a.b",
        Severity.LOW,
        1.0,
        (
            Evidence("file", "package/a.js:12"),
            Evidence("metadata", "time.created"),
            Evidence("file", "package/b.js"),
        ),
    )
    assert evidence_files(f) == {"package/a.js", "package/b.js"}
