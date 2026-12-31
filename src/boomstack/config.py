"""Load and validate BoomStack configuration.

The packaged ``defaults.toml`` is always loaded first. An optional override file may change any
value but may not add keys: an unknown key is almost always a typo, and a typo that silently falls
back to a default would quietly weaken the gate. Validation errors raise ``ConfigError`` with the
offending key so the CLI can report it as a usage error.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from types import MappingProxyType
from typing import Any
from urllib.parse import urlsplit

from .models import Severity, Thresholds

DEFAULTS_RESOURCE = "defaults.toml"

# Deterministic risk rules; the conditions live in the risk engine, the scores in configuration.
RULE_IDS: tuple[str, ...] = (
    "install_hook_remote_exec",
    "integrity_missing",
    "archive_path_traversal",
    "install_hook_runs_obfuscated_js",
    "build_runs_hidden_code",
    "startup_runs_hidden_code",
    "build_or_startup_uses_network",
    "build_names_startup_file",
    "install_or_startup_sends_secrets",
    "import_sends_secrets",
    "encoded_eval_same_file",
    "integrity_mismatch",
)

SUPPORTED_AGGREGATIONS = ("max",)

# On Windows the registry URL reaches npm.CMD, whose arguments pass through the cmd.exe parser, so
# only characters that parser treats literally are accepted. \Z rather than $, which would also
# accept a trailing newline.
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_HOST_RE = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*\Z")
_PATH_RE = re.compile(r"^[A-Za-z0-9._~/-]*\Z")
_PRINTABLE_ASCII_RE = re.compile(r"^[\x21-\x7e]+\Z")


class ConfigError(ValueError):
    """The configuration is invalid; the message names the key."""


@dataclass(frozen=True, slots=True)
class Limits:
    scan_timeout_s: int
    python_s_per_mb: int
    tree_timeout_s: int
    parallel_scans: int
    connect_timeout_s: int
    read_timeout_s: int
    max_packument_mb: int
    max_packument_parts: int
    max_tarball_mb: int
    max_members: int
    max_declared_total_mb: int
    max_compression_ratio: int
    max_file_mb: int
    max_code_files: int
    max_code_total_mb: int
    npm_install_timeout_s: int
    pip_timeout_s: int
    plugin_timeout_s: int

    @property
    def longest_scan_s(self) -> int:
        """What a scan can get in all: as much code as is read at most, and all of it Python."""
        return self.scan_timeout_s + self.max_code_total_mb * self.python_s_per_mb


@dataclass(frozen=True, slots=True)
class RiskSettings:
    aggregation: str
    severity_weights: Mapping[Severity, float]
    thresholds: Thresholds
    rule_scores: Mapping[str, float]

    def weight(self, severity: Severity) -> float:
        return self.severity_weights[severity]


@dataclass(frozen=True, slots=True)
class AdvisorySettings:
    enabled: bool
    cache_max_age_hours: int


@dataclass(frozen=True, slots=True)
class Config:
    registry: str
    limits: Limits
    risk: RiskSettings
    sources: tuple[str, ...]  # files the values came from, in load order
    advisories: AdvisorySettings


def load_config(override: Path | None = None) -> Config:
    """Return the defaults, with values from ``override`` applied if a path is given."""
    defaults_text = resources.files("boomstack").joinpath(DEFAULTS_RESOURCE).read_text("utf-8")
    data = _parse(defaults_text, f"<package>/{DEFAULTS_RESOURCE}")
    sources = [f"<package>/{DEFAULTS_RESOURCE}"]
    if override is not None:
        try:
            override_text = override.read_text(encoding="utf-8")
        except OSError as exc:
            raise ConfigError(f"cannot read config file {override}: {exc.strerror}") from exc
        data = _merge(data, _parse(override_text, str(override)), path="")
        sources.append(str(override))
    return _build(data, tuple(sources))


def validate_registry_url(url: str) -> str:
    """Return the registry base URL without a trailing slash, or raise ``ConfigError``."""
    if not isinstance(url, str) or not url:
        raise ConfigError("scan.registry must be a non-empty string")
    # urlsplit silently drops tabs and line breaks, so the parsed parts could pass every check
    # below while the original string, which is what gets returned and used, still holds them.
    if not _PRINTABLE_ASCII_RE.match(url):
        raise ConfigError(f"scan.registry must be printable ASCII with no spaces: {url!r}")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise ConfigError(f"scan.registry is not a valid URL: {url!r}") from exc
    if parts.scheme != "https":
        raise ConfigError(f"scan.registry must use https, got {url!r}")
    if parts.username or parts.password:
        raise ConfigError("scan.registry must not contain credentials; use npm's own auth config")
    if parts.query or parts.fragment:
        raise ConfigError("scan.registry must not have a query or fragment")
    host = parts.hostname or ""
    if not _HOST_RE.match(host):
        raise ConfigError(f"scan.registry has an invalid host: {url!r}")
    try:
        parts.port  # noqa: B018 - raises ValueError for an out-of-range port
    except ValueError as exc:
        raise ConfigError(f"scan.registry has an invalid port: {url!r}") from exc
    if not _PATH_RE.match(parts.path):
        raise ConfigError(f"scan.registry path has characters that are not allowed: {url!r}")
    return url.rstrip("/")


def _parse(text: str, origin: str) -> dict[str, Any]:
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{origin}: {exc}") from exc


def _merge(base: dict[str, Any], override: Mapping[str, Any], path: str) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        dotted = f"{path}.{key}" if path else key
        if key not in base:
            raise ConfigError(f"unknown configuration key: {dotted}")
        if isinstance(base[key], dict):
            if not isinstance(value, dict):
                raise ConfigError(f"{dotted} must be a table")
            merged[key] = _merge(base[key], value, dotted)
        else:
            merged[key] = value
    return merged


def _number(value: Any, key: str) -> float:
    # bool is a subclass of int in Python; "true" is never a valid weight or limit.
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ConfigError(f"{key} must be a number, got {value!r}")
    return float(value)


def _positive_int(value: Any, key: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ConfigError(f"{key} must be a positive integer, got {value!r}")
    return value


def _unit(value: Any, key: str) -> float:
    number = _number(value, key)
    if not 0.0 <= number <= 1.0:
        raise ConfigError(f"{key} must be between 0 and 1, got {value!r}")
    return number


def _exact_keys(table: Mapping[str, Any], expected: tuple[str, ...], section: str) -> None:
    missing = [k for k in expected if k not in table]
    if missing:
        raise ConfigError(f"{section} is missing: {', '.join(missing)}")
    extra = sorted(set(table) - set(expected))
    if extra:
        raise ConfigError(f"unknown keys in {section}: {', '.join(extra)}")


def _build(data: Mapping[str, Any], sources: tuple[str, ...]) -> Config:
    registry = validate_registry_url(data["scan"]["registry"])

    limits_table = data["limits"]
    limit_names = tuple(Limits.__dataclass_fields__)
    _exact_keys(limits_table, limit_names, "limits")
    limits = Limits(**{n: _positive_int(limits_table[n], f"limits.{n}") for n in limit_names})

    risk = data["risk"]
    if risk["aggregation"] not in SUPPORTED_AGGREGATIONS:
        raise ConfigError(
            f"risk.aggregation must be one of {SUPPORTED_AGGREGATIONS}, got {risk['aggregation']!r}"
        )

    weights_table = risk["severity_weights"]
    _exact_keys(weights_table, tuple(s.value for s in Severity), "risk.severity_weights")
    weights = {
        s: _unit(weights_table[s.value], f"risk.severity_weights.{s.value}") for s in Severity
    }
    ordered = [weights[s] for s in Severity]
    if ordered != sorted(ordered):
        raise ConfigError("risk.severity_weights must not decrease from info to critical")

    cutoffs = risk["cutoffs"]
    try:
        thresholds = Thresholds(
            medium=_number(cutoffs["medium"], "risk.cutoffs.medium"),
            t1=_number(cutoffs["t1"], "risk.cutoffs.t1"),
            t2=_number(cutoffs["t2"], "risk.cutoffs.t2"),
        )
    except ValueError as exc:
        raise ConfigError(f"risk.cutoffs: {exc}") from exc

    rules_table = risk["rules"]
    _exact_keys(rules_table, RULE_IDS, "risk.rules")
    rule_scores = {r: _unit(rules_table[r], f"risk.rules.{r}") for r in RULE_IDS}

    advisories_table = data["advisories"]
    _exact_keys(advisories_table, tuple(AdvisorySettings.__dataclass_fields__), "advisories")
    enabled = advisories_table["enabled"]
    if not isinstance(enabled, bool):
        raise ConfigError(f"advisories.enabled must be true or false, got {enabled!r}")
    advisories = AdvisorySettings(
        enabled=enabled,
        cache_max_age_hours=_positive_int(
            advisories_table["cache_max_age_hours"], "advisories.cache_max_age_hours"
        ),
    )

    return Config(
        registry=registry,
        limits=limits,
        risk=RiskSettings(
            aggregation=risk["aggregation"],
            severity_weights=MappingProxyType(weights),
            thresholds=thresholds,
            rule_scores=MappingProxyType(rule_scores),
        ),
        sources=sources,
        advisories=advisories,
    )
