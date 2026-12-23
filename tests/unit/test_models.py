from dataclasses import FrozenInstanceError

import pytest

from boomstack.models import (
    MAX_EXCERPT_CHARS,
    Evidence,
    FeatureSet,
    FeatureValue,
    PackageIdentity,
    PluginFinding,
    RiskAssessment,
    RiskComponents,
    Severity,
    Thresholds,
)

IDENTITY = PackageIdentity("npm", "express", "5.2.1", "https://registry.npmjs.org")
THRESHOLDS = Thresholds(medium=0.2, t1=0.4, t2=0.75)


def assessment(**changes):
    values = {
        "package": IDENTITY,
        "risk_index": 0.1,
        "band": "low",
        "components": RiskComponents(s_rule=0.0, s_plugin=0.1, s_ml=None),
        "aggregation": "max(s_rule, s_plugin)",
        "thresholds": THRESHOLDS,
    }
    values.update(changes)
    return RiskAssessment(**values)


def test_records_are_frozen():
    with pytest.raises(FrozenInstanceError):
        IDENTITY.version = "4.0.0"  # type: ignore[misc]


@pytest.mark.parametrize(
    ("package_manager", "ecosystem"), [("npm", "npm"), ("bun", "npm"), ("pip", "pypi")]
)
def test_the_package_manager_decides_the_ecosystem(package_manager, ecosystem):
    assert PackageIdentity(package_manager, "p", "1.0.0", "").ecosystem == ecosystem


def test_an_ecosystem_is_not_accepted_as_a_package_manager():
    with pytest.raises(ValueError, match="unknown package manager: 'pypi'"):
        PackageIdentity("pypi", "p", "1.0.0", "")  # type: ignore[arg-type]


def test_mapping_fields_cannot_be_changed_through_the_original_dict():
    source = {"useEval": FeatureValue("useEval", True)}
    features = FeatureSet("npm-features-v1", "0.1.0", source)
    source["useEval"] = FeatureValue("useEval", False)
    assert features.values["useEval"].value is True
    with pytest.raises(TypeError):
        features.values["x"] = FeatureValue("x", 1)  # type: ignore[index]


def test_severity_order_and_raise():
    assert Severity.INFO.rank < Severity.LOW.rank < Severity.CRITICAL.rank
    assert Severity.MEDIUM.raised() is Severity.HIGH
    assert Severity.CRITICAL.raised(3) is Severity.CRITICAL
    with pytest.raises(ValueError, match="negative"):
        Severity.INFO.raised(-1)


def test_long_excerpts_are_truncated():
    evidence = Evidence("file", "package/index.js:1", "x" * 1000)
    assert len(evidence.excerpt) == MAX_EXCERPT_CHARS
    assert evidence.excerpt.endswith("...")


def test_finding_requires_signal_severity_and_confidence():
    with pytest.raises(ValueError, match="needs a signal_id"):
        PluginFinding("install-hooks", "0.1.0", "finding", signal_id="hooks.present")
    with pytest.raises(ValueError, match="family.name"):
        PluginFinding("install-hooks", "0.1.0", "finding", "present", Severity.LOW, 1.0)
    with pytest.raises(ValueError, match="between 0 and 1"):
        PluginFinding("install-hooks", "0.1.0", "finding", "hooks.present", Severity.LOW, 1.5)


def test_finding_family_is_the_signal_prefix():
    finding = PluginFinding(
        "install-hooks", "0.1.0", "finding", "hooks.remote_exec", Severity.CRITICAL, 0.95
    )
    assert finding.family == "hooks"
    assert PluginFinding("typosquat", "0.1.0", "skipped").family is None


@pytest.mark.parametrize(
    ("medium", "t1", "t2"), [(0.4, 0.4, 0.75), (0.2, 0.8, 0.75), (0, 0.4, 0.75), (0.2, 0.4, 1.5)]
)
def test_thresholds_must_be_ordered(medium, t1, t2):
    with pytest.raises(ValueError):
        Thresholds(medium=medium, t1=t1, t2=t2)


@pytest.mark.parametrize("band", ["low", "medium"])
def test_incomplete_scan_is_never_low_or_medium(band):
    with pytest.raises(ValueError, match="incomplete"):
        assessment(band=band, complete=False)


def test_incomplete_scan_may_be_unknown_or_critical():
    assert assessment(band="unknown", complete=False).band == "unknown"
    assert assessment(band="critical", risk_index=1.0, complete=False).band == "critical"


@pytest.mark.parametrize(
    "signal_id", [".remote_exec", "hooks.", "Hooks.present", "hooks.a.b", "a b.c", "a.b\n"]
)
def test_malformed_signal_ids_are_rejected(signal_id):
    with pytest.raises(ValueError, match="family.name"):
        PluginFinding("install-hooks", "0.1.0", "finding", signal_id, Severity.LOW, 1.0)
