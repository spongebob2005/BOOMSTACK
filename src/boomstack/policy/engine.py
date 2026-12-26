"""Load a policy file and turn a risk assessment into Allow, Warn or Block.

Order of evaluation:

1. Exceptions run first. An exception names one exact package version, the signals it waives, a
   reason and an expiry date. It removes those findings before risk is scored, so a reviewed
   behaviour stops counting for that one version only. An expired exception is ignored and
   reported, never silently applied.
2. Risk is scored on the remaining findings (in the risk engine).
3. Rules are checked in file order; the first match decides. The last rule must be the default,
   with no condition, so every package gets an explicit decision.

Validation is strict: an unknown key, a misspelt action or band, or an exception without an
expiry is an error naming where it is. A policy that silently allows because of a typo would be a
security hole.

Some signals cannot be waived by an exception: integrity, acquisition, archive and analysis
signals and an identity mismatch mean the bytes are not what the registry published, the archive
is hostile, or the scan did not finish, and no review of a package's behaviour changes that.
Advisory signals cannot be waived either: a reviewer's reading of the code does not outweigh a
published malicious-package advisory, and a lookup that failed is a scan that did not finish.

A package is named as ``[ecosystem:]name[@version]``. Without a prefix it is an npm package, and
``pypi:requests@2.34.2`` is a PyPI one, so nothing said about a package applies to an unrelated
one that has the same name in another ecosystem.

A local tarball names itself: its package.json says what it is, and nothing checks that claim. An
unverified identity therefore never matches an exception, and matches a ``package`` condition only
in a rule that blocks, so renaming a tarball can make its decision stricter but never looser.
"""

from __future__ import annotations

import hashlib
import re
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from importlib import resources
from pathlib import Path
from typing import Any

from ..ecosystems.reference import PackageReference, parse_reference
from ..models import (
    Action,
    Evidence,
    Mode,
    PackageIdentity,
    PluginFinding,
    PolicyDecision,
    RiskAssessment,
    Severity,
)

POLICY_PLUGIN_ID = "policy"
POLICY_ENGINE_VERSION = "0.1.0"
DEFAULT_POLICY_RESOURCE = "policy/default_policy.toml"

ACTIONS: tuple[str, ...] = ("allow", "warn", "block")  # from the least to the most strict
BANDS: tuple[str, ...] = ("low", "medium", "high", "critical", "unknown")
# Facts about the bytes and the scan rather than behaviour a reviewer can accept: a tampered or
# hostile archive, a mismatched identity, a published advisory, or a scan that could not finish.
NON_WAIVABLE_SIGNALS = frozenset({"manifest.identity_mismatch"})
NON_WAIVABLE_FAMILIES = frozenset({"acquisition", "integrity", "archive", "analysis", "advisory"})

_RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\Z")
_SIGNAL_RE = re.compile(r"^[a-z][a-z0-9_]*\.(?:[a-z][a-z0-9_]*|\*)\Z")
_WHEN_KEYS = frozenset({"band", "signal", "complete", "package"})


class PolicyError(ValueError):
    """The policy file is invalid; the message says where."""


@dataclass(frozen=True, slots=True)
class PolicyException:
    id: str
    package: PackageReference  # always one exact version
    allow_signals: tuple[str, ...]
    reason: str
    expires: date

    def waives(self, finding: PluginFinding) -> bool:
        return finding.signal_id is not None and any(
            _signal_matches(pattern, finding.signal_id) for pattern in self.allow_signals
        )


@dataclass(frozen=True, slots=True)
class PolicyRule:
    id: str
    when: Mapping[str, Any]  # "package" holds a PackageReference
    action: Action | Mapping[str, Action]


@dataclass(frozen=True, slots=True)
class Policy:
    version: str
    exceptions: tuple[PolicyException, ...]
    rules: tuple[PolicyRule, ...]
    ci_warn: Action
    sha256: str
    source: str


@dataclass(frozen=True, slots=True)
class ExceptionResult:
    findings: tuple[PluginFinding, ...]  # what remains to be scored
    applied: tuple[str, ...]  # ids of exceptions that waived at least one finding
    notes: tuple[PluginFinding, ...]  # policy findings, such as an expired exception
    # Each removed finding with the id of the exception that removed it, for the report.
    waived: tuple[tuple[PluginFinding, str], ...] = ()


def load_policy(path: Path | None = None) -> Policy:
    if path is None:
        raw = resources.files("boomstack").joinpath(DEFAULT_POLICY_RESOURCE).read_bytes()
        source = f"<package>/{DEFAULT_POLICY_RESOURCE}"
    else:
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise PolicyError(f"cannot read policy {path}: {exc.strerror}") from exc
        # Forward slashes on every OS, so the same policy file gives the same report everywhere.
        source = path.as_posix()
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError(f"{source}: {exc}") from exc
    return _build(data, source, hashlib.sha256(raw).hexdigest())


def is_waivable(signal: str) -> bool:
    """False for a signal id, or a "family.*" pattern, that an exception may never waive."""
    family = signal.split(".", 1)[0]
    if family in NON_WAIVABLE_FAMILIES or signal in NON_WAIVABLE_SIGNALS:
        return False
    return not (
        signal.endswith(".*") and any(s.startswith(f"{family}.") for s in NON_WAIVABLE_SIGNALS)
    )


def detect_mode(ci_flag: bool, environ: Mapping[str, str]) -> Mode:
    """``ci`` with --ci or when the CI variable is set to true or 1, as CI services do."""
    if ci_flag or environ.get("CI", "").strip().lower() in ("true", "1"):
        return "ci"
    return "developer"


def apply_exceptions(
    policy: Policy,
    identity: PackageIdentity,
    findings: Sequence[PluginFinding],
    today: date,
    *,
    identity_verified: bool,
) -> ExceptionResult:
    """Remove the findings an active exception waives.

    ``identity_verified`` is True only when the name and version come from the registry that
    served the checked bytes; a self-declared identity never earns a waiver.
    """
    matching = [e for e in policy.exceptions if identity_verified and e.package.matches(identity)]
    active = [e for e in matching if today <= e.expires]
    notes = tuple(_expired_note(e) for e in matching if today > e.expires)

    kept: list[PluginFinding] = []
    applied: list[str] = []
    waived: list[tuple[PluginFinding, str]] = []
    for finding in findings:
        waiver = next((e for e in active if e.waives(finding)), None)
        # Checked again here, not only when the policy is loaded, so no way of building a policy
        # can waive a signal that must never be waived.
        allowed = finding.signal_id is not None and is_waivable(finding.signal_id)
        if waiver is None or finding.status != "finding" or not allowed:
            kept.append(finding)
            continue
        waived.append((finding, waiver.id))
        if waiver.id not in applied:
            applied.append(waiver.id)
    return ExceptionResult(tuple(kept), tuple(applied), notes, tuple(waived))


def decide(
    policy: Policy,
    assessment: RiskAssessment,
    mode: Mode,
    applied_exceptions: Sequence[str] = (),
    *,
    identity_verified: bool,
) -> PolicyDecision:
    for rule in policy.rules:
        action = rule.action if isinstance(rule.action, str) else rule.action[mode]
        if mode == "ci" and action == "warn":
            action = policy.ci_warn
        package_allowed = identity_verified or action == "block"
        if _rule_matches(rule, assessment, package_allowed=package_allowed):
            return PolicyDecision(
                action=action,
                rule_id=rule.id,
                policy_version=policy.version,
                mode=mode,
                exception_id=",".join(applied_exceptions) or None,
                policy_sha256=policy.sha256,
            )
    # Unreachable for a validated policy, whose last rule has no condition; kept as a safe stop.
    raise PolicyError(f"{policy.source}: no rule matched")


def strictness(action: Action) -> int:
    """The larger, the stricter."""
    return ACTIONS.index(action)


def _rule_matches(rule: PolicyRule, assessment: RiskAssessment, *, package_allowed: bool) -> bool:
    when = rule.when
    if "band" in when and assessment.band != when["band"]:
        return False
    if "complete" in when and assessment.complete != when["complete"]:
        return False
    if "package" in when and not (package_allowed and when["package"].matches(assessment.package)):
        return False
    if "signal" in when:
        signals = {f.signal_id for f in assessment.findings if f.status == "finding"}
        if not any(s and _signal_matches(when["signal"], s) for s in signals):
            return False
    return True


def _signal_matches(pattern: str, signal_id: str) -> bool:
    if pattern.endswith(".*"):
        return signal_id.split(".", 1)[0] == pattern[:-2]
    return signal_id == pattern


def _expired_note(exception: PolicyException) -> PluginFinding:
    return PluginFinding(
        plugin_id=POLICY_PLUGIN_ID,
        plugin_version=POLICY_ENGINE_VERSION,
        status="finding",
        signal_id="policy.exception_expired",
        severity=Severity.INFO,
        confidence=1.0,
        evidence=(
            Evidence("metadata", f"exception.{exception.id}", f"expired {exception.expires}"),
        ),
        explanation=(
            f"Exception {exception.id!r} expired on {exception.expires} and was not applied."
        ),
    )


# Validation


def _build(data: Mapping[str, Any], source: str, digest: str) -> Policy:
    _only_keys(data, {"version", "exception", "rule", "modes"}, source)
    version = data.get("version")
    if not isinstance(version, str) or not version.strip():
        raise PolicyError(f"{source}: 'version' must be a non-empty string")

    raw_exceptions = data.get("exception", [])
    if not isinstance(raw_exceptions, list):
        raise PolicyError(f"{source}: 'exception' must be an array of tables ([[exception]])")
    exceptions = tuple(
        _exception(item, f"{source}: exception {n}", n)
        for n, item in enumerate(raw_exceptions, start=1)
    )
    _unique((e.id for e in exceptions), f"{source}: exception")

    raw_rules = data.get("rule")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise PolicyError(f"{source}: at least one [[rule]] is required")
    rules = tuple(_rule(item, f"{source}: rule {n}") for n, item in enumerate(raw_rules, start=1))
    _unique((r.id for r in rules), f"{source}: rule")
    for n, rule in enumerate(rules, start=1):
        last = n == len(rules)
        if last and rule.when:
            raise PolicyError(
                f"{source}: the last rule ({rule.id!r}) must have no 'when', so that every "
                "package gets an explicit decision"
            )
        if not last and not rule.when:
            raise PolicyError(
                f"{source}: rule {n} ({rule.id!r}) has no 'when', so the rules after it "
                "can never match"
            )

    ci_warn = _modes(data.get("modes", {}), source)
    return Policy(version.strip(), exceptions, rules, ci_warn, digest, source)


def _only_keys(table: Any, allowed: set[str], where: str, required: set[str] = frozenset()) -> None:
    if not isinstance(table, dict):
        raise PolicyError(f"{where}: expected a table")
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise PolicyError(f"{where}: unknown key(s) {', '.join(unknown)}")
    missing = sorted(required - set(table))
    if missing:
        raise PolicyError(f"{where}: missing key(s) {', '.join(missing)}")


def _unique(ids, where: str) -> None:
    seen: set[str] = set()
    for item in ids:
        if item in seen:
            raise PolicyError(f"{where} id {item!r} is used twice")
        seen.add(item)


def _package(value: Any, where: str) -> PackageReference:
    if not isinstance(value, str):
        raise PolicyError(f"{where}, got {value!r}")
    try:
        return parse_reference(value)
    except ValueError as exc:
        raise PolicyError(f"{where}, got {value!r}: {exc}") from exc


def _exception(item: Any, where: str, n: int) -> PolicyException:
    _only_keys(
        item,
        {"id", "package", "allow_signals", "reason", "expires"},
        where,
        required={"package", "allow_signals", "reason", "expires"},
    )
    exception_id = item.get("id", f"exception-{n}")
    if not isinstance(exception_id, str) or not _RULE_ID_RE.match(exception_id):
        raise PolicyError(f"{where}: 'id' must use lowercase letters, digits and hyphens")
    expected = f"{where}: 'package' must be an exact name@version"
    package = _package(item["package"], expected)
    if package.version is None:
        raise PolicyError(f"{expected}, got {item['package']!r}")

    signals = item["allow_signals"]
    if not isinstance(signals, list) or not signals:
        raise PolicyError(f"{where}: 'allow_signals' must be a non-empty list of signal ids")
    for signal in signals:
        if not isinstance(signal, str) or not _SIGNAL_RE.match(signal):
            raise PolicyError(f"{where}: {signal!r} is not a signal id such as 'hooks.present'")
        if not is_waivable(signal):
            raise PolicyError(f"{where}: {signal!r} cannot be waived by an exception")

    reason = item["reason"]
    if not isinstance(reason, str) or not reason.strip():
        raise PolicyError(f"{where}: 'reason' must say why the exception is safe")
    expires = item["expires"]
    if isinstance(expires, str):
        try:
            expires = date.fromisoformat(expires)
        except ValueError as exc:
            raise PolicyError(f"{where}: 'expires' must be a date such as 2027-03-01") from exc
    if type(expires) is not date:
        raise PolicyError(f"{where}: 'expires' must be a date such as 2027-03-01")
    return PolicyException(exception_id, package, tuple(signals), reason.strip(), expires)


def _rule(item: Any, where: str) -> PolicyRule:
    _only_keys(item, {"id", "when", "action"}, where, required={"id", "action"})
    rule_id = item["id"]
    if not isinstance(rule_id, str) or not _RULE_ID_RE.match(rule_id):
        raise PolicyError(f"{where}: 'id' must use lowercase letters, digits and hyphens")
    where = f"{where} ({rule_id!r})"

    when = item.get("when", {})
    _only_keys(when, set(_WHEN_KEYS), f"{where} when")
    when = dict(when)
    if "band" in when and when["band"] not in BANDS:
        raise PolicyError(f"{where}: band must be one of {', '.join(BANDS)}")
    if "complete" in when and not isinstance(when["complete"], bool):
        raise PolicyError(f"{where}: complete must be true or false")
    if "signal" in when and (
        not isinstance(when["signal"], str) or not _SIGNAL_RE.match(when["signal"])
    ):
        raise PolicyError(f"{where}: signal must be an id such as 'hooks.present' or 'hooks.*'")
    if "package" in when:
        when["package"] = _package(
            when["package"], f"{where}: package must be a name or an exact name@version"
        )

    action = item["action"]
    if isinstance(action, dict):
        _only_keys(action, {"developer", "ci"}, f"{where} action", required={"developer", "ci"})
        if any(a not in ACTIONS for a in action.values()):
            raise PolicyError(f"{where}: actions must be one of {', '.join(ACTIONS)}")
    elif action not in ACTIONS:
        raise PolicyError(f"{where}: action must be one of {', '.join(ACTIONS)}")
    return PolicyRule(rule_id, when, action if isinstance(action, str) else dict(action))


def _modes(modes: Any, source: str) -> Action:
    _only_keys(modes, {"ci"}, f"{source}: modes")
    ci = modes.get("ci", {})
    _only_keys(ci, {"warn"}, f"{source}: modes.ci")
    warn = ci.get("warn", "block")
    if warn not in ("allow", "block"):
        raise PolicyError(f"{source}: modes.ci.warn must be 'allow' or 'block'")
    return warn
