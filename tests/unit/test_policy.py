from datetime import date
from importlib import resources

import pytest

from boomstack.ecosystems.reference import PackageReference
from boomstack.models import (
    Evidence,
    PackageIdentity,
    PluginFinding,
    RiskAssessment,
    RiskComponents,
    Severity,
    Thresholds,
)
from boomstack.policy.engine import (
    DEFAULT_POLICY_RESOURCE,
    PolicyError,
    apply_exceptions,
    decide,
    detect_mode,
    load_policy,
    strictness,
)

ID = PackageIdentity("npm", "sharp", "0.33.5", "https://registry.npmjs.org")
TODAY = date(2026, 12, 9)


def finding(signal, severity=Severity.LOW):
    return PluginFinding(
        "t", "1", "finding", signal, severity, 1.0, (Evidence("file", "package/a.js"),)
    )


def assessment(band="low", complete=True, findings=(), identity=ID):
    return RiskAssessment(
        package=identity,
        risk_index={"low": 0.1, "medium": 0.3, "high": 0.5, "critical": 0.9, "unknown": 0.1}[band],
        band=band,
        components=RiskComponents(0.0, 0.0, None),
        aggregation="max(s_rule, s_plugin)",
        thresholds=Thresholds(0.2, 0.4, 0.75),
        findings=tuple(findings),
        complete=complete,
    )


def write(tmp_path, text):
    path = tmp_path / "policy.toml"
    path.write_text(text, encoding="utf-8")
    return path


BASE_RULES = """
[[rule]]
id = "warn-high"
when = { band = "high" }
action = "warn"

[[rule]]
id = "default"
action = "allow"
"""


# Decisions of the default policy


@pytest.mark.parametrize(
    ("band", "complete", "mode", "action", "rule"),
    [
        ("low", True, "developer", "allow", "default"),
        ("medium", True, "developer", "allow", "default"),
        ("high", True, "developer", "warn", "warn-high"),
        ("high", True, "ci", "block", "warn-high"),
        ("critical", True, "developer", "block", "block-critical"),
        ("unknown", False, "developer", "warn", "incomplete-scan"),
        ("unknown", False, "ci", "block", "incomplete-scan"),
        ("critical", False, "developer", "block", "block-critical"),
    ],
)
def test_default_policy_is_eq_2(band, complete, mode, action, rule):
    policy = load_policy()
    decision = decide(policy, assessment(band, complete), mode, identity_verified=True)
    assert (decision.action, decision.rule_id, decision.mode) == (action, rule, mode)
    assert decision.policy_version == "default-0.2"
    assert len(decision.policy_sha256) == 64


def test_integrity_mismatch_blocks_whatever_the_band():
    policy = load_policy()
    decision = decide(
        policy,
        assessment("low", findings=[finding("integrity.mismatch")]),
        "developer",
        identity_verified=True,
    )
    assert (decision.action, decision.rule_id) == ("block", "block-integrity-mismatch")


def test_signal_wildcards_and_package_rules(tmp_path):
    policy = load_policy(
        write(
            tmp_path,
            'version = "t"\n'
            '[[rule]]\nid = "deny-left-pad"\nwhen = { package = "left-pad" }\naction = "block"\n'
            '[[rule]]\nid = "hooks"\nwhen = { signal = "hooks.*" }\naction = "warn"\n' + BASE_RULES,
        )
    )
    left_pad = PackageIdentity("npm", "left-pad", "1.3.0", "")
    assert (
        decide(policy, assessment(identity=left_pad), "developer", identity_verified=True).rule_id
        == "deny-left-pad"
    )
    hooked = assessment(findings=[finding("hooks.present")])
    assert decide(policy, hooked, "developer", identity_verified=True).rule_id == "hooks"
    assert (
        decide(
            policy,
            assessment(findings=[finding("net.outbound")]),
            "developer",
            identity_verified=True,
        ).rule_id
        == "default"
    )


def test_ci_warn_can_be_configured_to_allow(tmp_path):
    policy = load_policy(
        write(tmp_path, 'version = "t"\n' + BASE_RULES + '[modes.ci]\nwarn = "allow"\n')
    )
    assert decide(policy, assessment("high"), "ci", identity_verified=True).action == "allow"


# Validation


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (BASE_RULES, "'version'"),
        ('version = "t"\nverison = 1\n' + BASE_RULES, "unknown key"),
        ('version = "t"\n', "at least one"),
        ('version = "t"\n' + BASE_RULES + BASE_RULES, "used twice"),
        ('version = "t"\n[[rule]]\nid = "x"\nwhen = { band = "hihg" }\naction = "warn"\n', "band"),
        ('version = "t"\n[[rule]]\nid = "x"\naction = "alow"\n', "action"),
        (
            'version = "t"\n[[rule]]\nid = "x"\nwhen = { band = "high" }\naction = "warn"\n',
            "last rule",
        ),
        ('version = "t"\n[[rule]]\nid = "a"\naction = "allow"\n' + BASE_RULES, "can never match"),
        (
            'version = "t"\n[[rule]]\nid = "x"\nwhen = { score = 1 }\naction = "warn"\n',
            "unknown key",
        ),
        ('version = "t"\n[[rule]]\nid = "x"\naction = { developer = "warn" }\n', "missing"),
        ('version = "t"\n[[rule]]\nid = "Bad Id"\naction = "allow"\n', "'id'"),
        ('version = "t"\n' + BASE_RULES + '[modes.ci]\nwarn = "warn"\n', "modes.ci.warn"),
        ('version = "t"\nrule = ]\nx = 1\n', "line 2"),
        (
            'version = "t"\n[[rule]]\nid = "x"\nwhen = { package = "PyPI:evil" }\n'
            'action = "block"\n' + BASE_RULES,
            "unknown ecosystem 'PyPI', expected 'npm:' or 'pypi:'",
        ),
        (
            'version = "t"\n[[rule]]\nid = "x"\nwhen = { package = "evil\\n" }\n'
            'action = "block"\n' + BASE_RULES,
            "not a valid npm name",
        ),
    ],
)
def test_invalid_policies_are_rejected_with_a_location(tmp_path, text, message):
    with pytest.raises(PolicyError, match=message):
        load_policy(write(tmp_path, text))


def exception_policy(tmp_path, **fields):
    entry = {
        "package": '"sharp@0.33.5"',
        "allow_signals": '["hooks.present", "hooks.runs_js"]',
        "reason": '"native build reviewed by the team"',
        "expires": "2027-03-01",
        **fields,
    }
    body = "\n".join(f"{k} = {v}" for k, v in entry.items() if v is not None)
    return write(tmp_path, f'version = "t"\n[[exception]]\n{body}\n' + BASE_RULES)


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"package": '"sharp"'}, "exact name@version"),
        ({"package": '"sharp@^0.33"'}, "exact name@version"),
        ({"package": "7"}, "exact name@version"),
        ({"package": '"sharp@"'}, "not an exact npm version"),
        ({"package": '"requests@2.34"'}, "a name without a prefix is an npm package"),
        ({"package": '"pip:requests@2.34.2"'}, "unknown ecosystem 'pip'"),
        ({"package": '"pypi:requests"'}, "exact name@version"),
        ({"package": '"pypi:requests@2.*"'}, "not an exact pypi version"),
        ({"expires": None}, "missing"),
        ({"reason": '""'}, "reason"),
        ({"allow_signals": "[]"}, "non-empty"),
        ({"allow_signals": '["integrity.mismatch"]'}, "cannot be waived"),
        ({"allow_signals": '["integrity.*"]'}, "cannot be waived"),
        ({"allow_signals": '["archive.*"]'}, "cannot be waived"),
        ({"allow_signals": '["acquisition.host_mismatch"]'}, "cannot be waived"),
        ({"allow_signals": '["hooks"]'}, "not a signal id"),
        ({"expires": '"next year"'}, "date"),
        ({"expires": "2027-03-01T00:00:00"}, "date"),
    ],
)
def test_invalid_exceptions_are_rejected(tmp_path, fields, message):
    with pytest.raises(PolicyError, match=message):
        load_policy(exception_policy(tmp_path, **fields))


# Exceptions


def test_active_exception_waives_only_its_signals_for_its_version(tmp_path):
    policy = load_policy(exception_policy(tmp_path))
    findings = [finding("hooks.present"), finding("hooks.runs_js"), finding("net.outbound")]
    result = apply_exceptions(policy, ID, findings, TODAY, identity_verified=True)
    assert [f.signal_id for f in result.findings] == ["net.outbound"]
    assert result.applied == ("exception-1",)
    assert result.notes == ()

    other_version = PackageIdentity("npm", "sharp", "0.33.6", "")
    assert (
        len(
            apply_exceptions(
                policy, other_version, findings, TODAY, identity_verified=True
            ).findings
        )
        == 3
    )


def test_an_unverified_identity_never_earns_a_waiver(tmp_path):
    policy = load_policy(exception_policy(tmp_path))
    findings = [finding("hooks.present")]
    result = apply_exceptions(policy, ID, findings, TODAY, identity_verified=False)
    assert ([f.signal_id for f in result.findings], result.applied) == (["hooks.present"], ())


def test_package_rules_match_an_unverified_identity_only_when_they_block(tmp_path):
    policy = load_policy(
        write(
            tmp_path,
            'version = "t"\n'
            '[[rule]]\nid = "trust"\nwhen = { package = "left-pad" }\naction = "allow"\n'
            '[[rule]]\nid = "deny"\nwhen = { package = "evil" }\naction = "block"\n' + BASE_RULES,
        )
    )
    claimed = PackageIdentity("npm", "left-pad", "1.3.0", "")
    high = assessment("high", identity=claimed)
    assert decide(policy, high, "developer", identity_verified=False).rule_id != "trust"
    assert decide(policy, high, "developer", identity_verified=True).rule_id == "trust"
    evil = assessment(identity=PackageIdentity("npm", "evil", "1.0.0", ""))
    assert decide(policy, evil, "developer", identity_verified=False).rule_id == "deny"


def test_expired_exception_is_ignored_and_reported(tmp_path):
    policy = load_policy(exception_policy(tmp_path, expires="2026-01-01"))
    result = apply_exceptions(policy, ID, [finding("hooks.present")], TODAY, identity_verified=True)
    assert [f.signal_id for f in result.findings] == ["hooks.present"]
    assert result.applied == ()
    (note,) = result.notes
    assert (note.signal_id, note.severity) == ("policy.exception_expired", Severity.INFO)


def test_applied_exceptions_are_named_in_the_decision(tmp_path):
    policy = load_policy(exception_policy(tmp_path))
    decision = decide(policy, assessment(), "developer", ("exception-1",), identity_verified=True)
    assert decision.exception_id == "exception-1"


def test_scoped_package_exceptions(tmp_path):
    policy = load_policy(exception_policy(tmp_path, package='"@img/sharp@0.33.5"'))
    assert policy.exceptions[0].package == PackageReference("npm", "@img/sharp", "0.33.5")


@pytest.mark.parametrize(
    ("package", "manager", "waived"),
    [
        ("requests@2.34.2", "npm", True),
        ("requests@2.34.2", "bun", True),
        ("requests@2.34.2", "pip", False),
        ("npm:requests@2.34.2", "npm", True),
        ("npm:requests@2.34.2", "pip", False),
        ("pypi:requests@2.34.2", "npm", False),
        ("pypi:requests@2.34.2", "bun", False),
        ("pypi:requests@2.34.2", "pip", True),
        ("pypi:requests@2.34.1", "pip", False),
    ],
)
def test_an_exception_holds_in_one_ecosystem_only(tmp_path, package, manager, waived):
    policy = load_policy(exception_policy(tmp_path, package=f'"{package}"'))
    identity = PackageIdentity(manager, "requests", "2.34.2", "https://registry.example")
    result = apply_exceptions(
        policy, identity, [finding("hooks.present")], TODAY, identity_verified=True
    )
    assert bool(result.applied) is waived
    assert bool(result.findings) is not waived


@pytest.mark.parametrize(
    ("package", "manager", "name", "version", "blocked"),
    [
        ("evil", "npm", "evil", "1.0.0", True),
        ("evil", "pip", "evil", "1.0.0", False),
        ("pypi:evil", "npm", "evil", "1.0.0", False),
        ("pypi:evil", "pip", "evil", "1.0.0", True),
        # A block has to hold for every spelling PyPI treats as the same project and version.
        ("pypi:Evil_Pkg", "pip", "evil-pkg", "1.0.0", True),
        ("pypi:evil-pkg@1.0", "pip", "Evil.Pkg", "1.0.0", True),
        ("pypi:evil-pkg@1.0", "pip", "evil-pkg", "1.0.1", False),
    ],
)
def test_a_package_rule_holds_in_one_ecosystem_only(
    tmp_path, package, manager, name, version, blocked
):
    policy = load_policy(
        write(
            tmp_path,
            f'version = "t"\n[[rule]]\nid = "deny"\nwhen = {{ package = "{package}" }}\n'
            'action = "block"\n' + BASE_RULES,
        )
    )
    package_scanned = assessment(identity=PackageIdentity(manager, name, version, ""))
    decision = decide(policy, package_scanned, "developer", identity_verified=False)
    assert (decision.rule_id == "deny") is blocked


@pytest.mark.parametrize(
    ("flag", "env", "mode"),
    [
        (False, {}, "developer"),
        (True, {}, "ci"),
        (False, {"CI": "true"}, "ci"),
        (False, {"CI": "1"}, "ci"),
        (False, {"CI": "false"}, "developer"),
    ],
)
def test_detect_mode(flag, env, mode):
    assert detect_mode(flag, env) == mode


def test_unreadable_policy_file(tmp_path):
    with pytest.raises(PolicyError, match="cannot read"):
        load_policy(tmp_path / "missing.toml")


def test_the_built_in_policy_has_the_same_bytes_on_every_system():
    # Its sha256 is in every report, so a checkout that converts line endings would change it.
    raw = resources.files("boomstack").joinpath(DEFAULT_POLICY_RESOURCE).read_bytes()
    assert b"\r" not in raw


def test_actions_are_ordered_by_how_strict_they_are():
    assert sorted(["block", "allow", "warn"], key=strictness) == ["allow", "warn", "block"]
