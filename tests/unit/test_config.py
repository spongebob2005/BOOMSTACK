from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from boomstack.config import RULE_IDS, ConfigError, load_config, validate_registry_url
from boomstack.models import Severity


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "override.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_defaults_load_with_placeholder_values():
    config = load_config()
    assert config.registry == "https://registry.npmjs.org"
    assert config.risk.aggregation == "max"
    assert config.risk.thresholds.medium == 0.20
    assert config.risk.thresholds.t1 == 0.40
    assert config.risk.thresholds.t2 == 0.75
    assert config.risk.weight(Severity.INFO) == 0.0
    assert config.risk.weight(Severity.CRITICAL) == 0.85
    assert set(config.risk.rule_scores) == set(RULE_IDS)
    assert config.limits.max_tarball_mb == 200
    assert config.sources == ("<package>/defaults.toml",)


def test_config_is_immutable():
    config = load_config()
    with pytest.raises(FrozenInstanceError):
        config.registry = "https://example.org"  # type: ignore[misc]
    with pytest.raises(TypeError):
        config.risk.rule_scores["integrity_mismatch"] = 0.0  # type: ignore[index]


def test_override_changes_only_named_values(tmp_path):
    path = write(tmp_path, "[risk.cutoffs]\nt1 = 0.5\n\n[limits]\nmax_tarball_mb = 10\n")
    config = load_config(path)
    assert config.risk.thresholds.t1 == 0.5
    assert config.risk.thresholds.t2 == 0.75
    assert config.limits.max_tarball_mb == 10
    assert config.sources[-1] == str(path)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[risk.cutoffs]\nt1 = 0.9\n", "cut-offs"),
        ("[risk.cutoffs]\ntl = 0.5\n", "unknown configuration key: risk.cutoffs.tl"),
        ("[scan]\nregistry = 'http://registry.npmjs.org'\n", "https"),
        ("[limits]\nmax_members = 0\n", "positive integer"),
        ("[limits]\nmax_members = true\n", "positive integer"),
        ("[risk.severity_weights]\nhigh = 0.2\n", "must not decrease"),
        ("[risk.rules]\nintegrity_mismatch = 1.5\n", "between 0 and 1"),
        ("[risk]\naggregation = 'noisy_or'\n", "risk.aggregation"),
        ("[risk]\ncutoffs = 3\n", "must be a table"),
        ("this is not toml", "override.toml"),
    ],
)
def test_invalid_override_is_rejected_with_the_key(tmp_path, text, message):
    with pytest.raises(ConfigError, match=message):
        load_config(write(tmp_path, text))


def test_missing_override_file_is_a_config_error(tmp_path):
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "absent.toml")


@pytest.mark.parametrize(
    "url",
    [
        "https://registry.npmjs.org/",
        "https://npm.example.org:8443/repository/npm-proxy",
    ],
)
def test_registry_url_accepted(url):
    assert not validate_registry_url(url).endswith("/")


@pytest.mark.parametrize(
    "url",
    [
        "http://registry.npmjs.org",
        "https://user:secret@registry.npmjs.org",
        "https://registry.npmjs.org/?x=1",
        "https://registry.npmjs.org/&calc",
        "https://registry.npmjs.org/a|b",
        "https://registry.npmjs.org/%20",
        "https://bad_host.example",
        "https://registry.npmjs.org:99999",
        "https://registry.npm\tjs.org",
        "https://registry.npmjs.org/\r\nx",
        "https://registry.npmjs.org\n",
        "https://registry.npmjs.org/x\n",
        "https://registry.npmjs.org/ x",
        "https://registry.npmjs.org/\u00e9",
        "https://[bad",
        "",
    ],
)
def test_registry_url_rejected(url):
    # Anything cmd.exe could interpret must never reach the npm.CMD command line.
    with pytest.raises(ConfigError):
        validate_registry_url(url)
