"""One decision for a package and everything that would be installed with it."""

import copy
import functools
import itertools
import json
from dataclasses import replace
from datetime import UTC, datetime

import pytest

from boomstack.asked import AskedPip
from boomstack.config import load_config
from boomstack.ecosystems.pypi.spec import parse_spec
from boomstack.installers.conflicts import Conflict
from boomstack.installers.plan import InstallPlan, PlannedPackage
from boomstack.models import PackageIdentity
from boomstack.policy.engine import ACTIONS, load_policy
from boomstack.report import (
    EXIT_ALLOWED,
    EXIT_BLOCKED,
    EXIT_WARN_NOT_CONFIRMED,
    GENERAL_NOTES,
    ONE_PACKAGE_NOTE,
    SCAN_ONLY_NOTE,
    STAGE_IDS,
    build_report,
    dump_report,
    render_text,
)
from boomstack.scan import scan_of_installed, scan_without_result
from boomstack.tree import PackageScan
from boomstack.tree_report import (
    FILES_OF_ANOTHER_PACKAGE,
    NOTHING_TO_INSTALL,
    build_tree_report,
)
from tests.fixtures.python_packages import TARGET
from tests.fixtures.report_sample import TREE_SAMPLE_PATH, tree_sample_report
from tests.unit.test_report import ROOT, STAGE_STATUSES, TOP_LEVEL

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=UTC)
CONFIG = load_config()
POLICY = load_policy()
ASKED = AskedPip(parse_spec("app"), TARGET)
EXIT_CODES = {"allow": EXIT_ALLOWED, "warn": EXIT_WARN_NOT_CONFIRMED, "block": EXIT_BLOCKED}


def planned(name: str, requested: bool = False) -> PlannedPackage:
    file = f"{name}-1.0-py3-none-any.whl"
    url = f"https://files.pythonhosted.org/packages/{file}"
    return PlannedPackage(name, "1.0", file, url, "sha256-AAAA", requested)


@functools.cache
def _unfinished_report(name: str) -> str:
    run = scan_without_result(planned(name), "it hung", ASKED, CONFIG, POLICY, "developer", now=NOW)
    return json.dumps(build_report(run, CONFIG, POLICY))


def scanned(name: str, action: str = "allow", score: float = 0.0, **changes) -> PackageScan:
    """A complete scan with this decision."""
    package = planned(name, requested=name == "app")
    report = json.loads(_unfinished_report(name))
    report["decision"] |= {"action": action, "rule_id": f"rule-for-{name}"}
    report["risk"] |= {
        **{"score": score, "band": "low", "complete": True, "incomplete_reasons": []},
        **changes.pop("risk", {}),
    }
    report["package"] = {
        **{"name": name, "version": "1.0", "sha256": "0" * 64, "registry": "https://pypi.org"},
        **{"integrity": package.integrity, "integrity_verified": True},
    }
    return PackageScan(package, report | changes)


def tree(
    *scans: PackageScan,
    kept: tuple[str, ...] = (),
    mode="developer",
    policy=POLICY,
    **options,
) -> dict:
    packages = tuple(scan.package for scan in scans)
    others = options.pop("elsewhere", ()), options.pop("own", ())
    plan = InstallPlan(packages, kept, "pip 26.3", *others)
    return build_tree_report(
        ASKED, plan, scans, CONFIG, policy, mode, duration_ms=1234, now=NOW, **options
    )


def names(report: dict) -> list[str]:
    return [found["name"] for found in report["dependencies"]]


# The decision


@pytest.mark.parametrize("actions", list(itertools.product(ACTIONS, repeat=3)))
def test_the_strictest_package_decides(actions):
    app, one, two = actions
    report = tree(scanned("one", one), scanned("app", app), scanned("two", two))
    expected = next(action for action in ("block", "warn", "allow") if action in actions)
    decision = report["decision"]
    assert decision["action"] == expected
    assert decision["effective_action"] == ("allow" if expected == "allow" else "block")
    assert decision["confirmed_by_user"] is None
    assert report["exit_code"] == EXIT_CODES[expected]
    if expected == "allow":
        assert decision["decided_by"] is None
        assert decision["rule_id"] == "rule-for-app"
    else:
        # The package that was asked for is named first, as it is what the person knows.
        by = next(n for n, a in (("app", app), ("one", one), ("two", two)) if a == expected)
        assert decision["decided_by"] == {"name": by, "version": "1.0"}
        assert decision["rule_id"] == f"rule-for-{by}"


def test_of_equally_strict_packages_the_riskiest_is_named():
    report = tree(scanned("app"), scanned("one", "warn", 0.5), scanned("two", "warn", 0.6))
    assert report["decision"]["decided_by"]["name"] == "two"


@pytest.mark.parametrize("action", ["", "Allow", "permit", None])
def test_an_unknown_action_blocks(action):
    report = tree(scanned("app"), scanned("one", action))
    assert report["decision"]["decided_by"]["name"] == "one"
    assert report["decision"]["action"] == report["decision"]["effective_action"] == "block"
    assert report["exit_code"] == EXIT_BLOCKED
    assert report["dependencies"][0]["decision"]["action"] == "block"
    assert "  BLOCK    one@1.0" in render_text(report)


@pytest.mark.parametrize(("mode", "action"), [("developer", "warn"), ("ci", "block")])
def test_a_dependency_that_nobody_checked_is_not_allowed(mode, action):
    run = scan_without_result(planned("lost"), "it hung", ASKED, CONFIG, POLICY, mode, now=NOW)
    lost = PackageScan(planned("lost"), build_report(run, CONFIG, POLICY))
    report = tree(scanned("app"), lost, mode=mode)
    assert report["decision"]["action"] == action
    [found] = report["dependencies"]
    assert (found["name"], found["version"], found["sha256"]) == ("lost", "1.0", None)
    assert found["integrity_verified"] is False
    assert found["risk"]["band"] == "unknown"
    assert "Not everything was checked in: lost@1.0." in report["limitations"]


# What the install does to other packages


def conflict(name: str, other: str, count: int = 1) -> Conflict:
    return Conflict(planned(name, requested=name == "app"), other, f"module {other}", count)


@pytest.mark.parametrize("name", ["app", "one"])
def test_an_allowed_package_with_files_of_another_one_is_a_warn(name):
    report = tree(scanned("app"), scanned("one"), conflicts=[conflict(name, "two", 3)])
    decision = report["decision"]
    assert (decision["action"], decision["effective_action"]) == ("warn", "block")
    assert decision["rule_id"] == FILES_OF_ANOTHER_PACKAGE
    assert decision["decided_by"] == {"name": name, "version": "1.0"}
    assert decision["exception_id"] is None
    assert report["exit_code"] == EXIT_WARN_NOT_CONFIRMED
    assert report["conflicts"] == [
        {"name": name, "version": "1.0", "other": "two", "what": "module two", "count": 3}
    ]
    [policy] = [stage for stage in report["stages"] if stage["id"] == "policy"]
    assert policy["detail"] == f"warn by rule {FILES_OF_ANOTHER_PACKAGE} for {name}@1.0"
    text = f"Conflicts: {name}@1.0 and two both have the module two and 2 other things, with"
    assert text in render_text(report)
    once = render_text(tree(scanned("app"), scanned("one"), conflicts=[conflict(name, "two")]))
    assert f"{name}@1.0 and two both have the module two, with different content\n" in once


@pytest.mark.parametrize("action", ["allow", "block"])
def test_the_policy_decides_about_files_of_another_package_in_ci(action):
    policy = replace(POLICY, ci_warn=action)
    report = tree(scanned("app"), mode="ci", policy=policy, conflicts=[conflict("app", "two")])
    assert report["decision"]["action"] == report["decision"]["effective_action"] == action
    assert report["exit_code"] == EXIT_CODES[action]
    by = None if action == "allow" else {"name": "app", "version": "1.0"}
    assert report["decision"]["decided_by"] == by
    assert len(report["conflicts"]) == 1


@pytest.mark.parametrize("action", ["warn", "block"])
def test_a_stricter_decision_stays_what_it_is(action):
    report = tree(scanned("app"), scanned("one", action), conflicts=[conflict("app", "two")])
    assert report["decision"]["action"] == action
    assert report["decision"]["rule_id"] == "rule-for-one"
    assert len(report["conflicts"]) == 1


def test_replaced_versions_are_named():
    replaced = {planned("one"): ("0.8", "0.9"), planned("app", requested=True): ()}
    report = tree(scanned("app"), scanned("one"), replaced=replaced)
    assert report["replaced"] == [{"name": "one", "from": "0.8, 0.9", "to": "1.0"}]
    assert "Replaces:  one 0.8, 0.9 by 1.0\n" in render_text(report)
    nothing = tree(scanned("app"), scanned("one"))
    assert (nothing["replaced"], nothing["conflicts"]) == ([], [])
    assert not any(word in render_text(nothing) for word in ("Replaces", "Conflicts"))


def test_text_shows_only_the_first_of_many():
    replaced = {planned(f"p{number}"): ("0.9",) for number in range(40)}
    scans = [scanned(package.name) for package in replaced]
    conflicts = [conflict(package.name, "x") for package in replaced]
    text = render_text(tree(scanned("app"), *scans, replaced=replaced, conflicts=conflicts))
    assert text.count(" and x both have the module x") == text.count(" 0.9 by 1.0") < 40
    assert text.count("more (use --json)") == 2


def test_names_from_an_environment_are_untrusted():
    hostile = Conflict(planned("one"), "two", "file a\x1b[31m\u202e", 1)
    replaced = {planned("one"): ("1\x1b[2J",)}
    text = render_text(tree(scanned("app"), scanned("one"), conflicts=[hostile], replaced=replaced))
    assert "\x1b" not in text
    assert "\u202e" not in text


# Scans that do not belong to the plan


def test_every_package_of_the_plan_needs_its_own_scan():
    scans = [scanned("app"), scanned("one")]
    plan = InstallPlan(tuple(scan.package for scan in scans), (), "pip 26.3")
    for wrong in (scans[:1], scans[::-1], [*scans, scanned("two")], [scans[0], scans[0]], []):
        with pytest.raises(ValueError, match="not those of the plan"):
            build_tree_report(ASKED, plan, wrong, CONFIG, POLICY, "developer", duration_ms=0)


@pytest.mark.parametrize("other", [{"name": "two"}, {"version": "2.0"}])
def test_the_report_of_another_package_is_refused(other):
    scan = scanned("one")
    scan.report["package"] |= other
    with pytest.raises(ValueError, match="the report of one@1.0 is about another package"):
        tree(scanned("app"), scan)


# What was installed before


def test_nothing_to_install_is_allowed_but_not_called_safe():
    report = tree(kept=("app",))
    assert report["decision"]["action"] == "allow"
    assert report["decision"]["rule_id"] == NOTHING_TO_INSTALL
    assert report["decision"]["policy_sha256"] == POLICY.sha256
    assert report["exit_code"] == EXIT_ALLOWED
    assert (report["package"], report["dependencies"]) == (None, [])
    assert (report["risk"]["band"], report["risk"]["complete"]) == ("unknown", False)
    assert report["risk"]["incomplete_reasons"] == ["app was installed before and was not scanned"]
    note = "app was installed before and was not scanned."
    assert report["limitations"] == [*GENERAL_NOTES, note, SCAN_ONLY_NOTE]
    assert report["generated_at"] == "2026-12-26T12:00:00.000Z"
    assert report["findings"] == []
    text = render_text(report)
    assert "Integrity: not checked: it was installed before" in text
    assert "band unknown" in text


def test_the_report_has_the_current_time_if_none_is_given():
    before = datetime.now(UTC).replace(microsecond=0)
    plan = InstallPlan((), ("app",), "pip 26.3")
    report = build_tree_report(ASKED, plan, (), CONFIG, POLICY, "developer", duration_ms=1)
    assert before <= datetime.fromisoformat(report["generated_at"]) <= datetime.now(UTC)


@pytest.mark.parametrize("action", ACTIONS)
def test_new_dependencies_of_an_installed_package_decide_alone(action):
    report = tree(scanned("one", action), kept=("app",))
    assert report["decision"]["action"] == action
    assert report["decision"]["rule_id"] == "rule-for-one"
    assert report["exit_code"] == EXIT_CODES[action]
    assert (report["package"], names(report)) == (None, ["one"])
    assert report["risk"]["band"] == "unknown"


def test_what_is_kept_is_listed_as_not_scanned():
    report = tree(scanned("app"), kept=("old", "older"))
    assert report["already_installed"] == ["old", "older"]
    [note] = [note for note in report["limitations"] if "installed before" in note]
    assert note.endswith("were not scanned: old, older.")
    [note] = [n for n in tree(kept=("app", "old"))["limitations"] if "installed before, " in n]
    assert note.endswith("were not scanned: old.")


def test_packages_for_other_systems_are_listed_as_not_scanned():
    report = tree(scanned("app"), elsewhere=("one@1.0.0",))
    assert report["for_other_systems"] == ["one@1.0.0"]
    [note] = [note for note in report["limitations"] if "lockfile" in note]
    assert note.startswith("1 package for another system is in the lockfile, but was not scanned")
    many = tuple(f"native-{number}@1.0.0" for number in range(9))
    [note] = [n for n in tree(elsewhere=many)["limitations"] if "lockfile" in n]
    assert note.startswith("9 packages for other systems are in the lockfile, but were not")
    assert note.endswith("native-2@1.0.0 and 6 more.")


def test_folders_of_the_project_are_named_as_not_scanned():
    [note] = [n for n in tree(scanned("app"), own=("one", "two"))["limitations"] if "Folders" in n]
    assert note.endswith("were not scanned: one, two.")
    assert not any("Folders" in note for note in tree(scanned("app"))["limitations"])


def test_without_a_look_at_the_files_the_report_does_not_claim_one():
    report = tree(scanned("app"), scanned("one"), conflicts=None)
    assert (report["conflicts"], report["decision"]["action"]) == (None, "allow")
    note = "Each of the 2 packages of this install was scanned on its own, not for what they do"
    assert f"{note} together." in report["limitations"]
    assert "Conflicts:" not in render_text(report)


# The report


def test_dependencies_are_listed_with_the_strictest_first():
    scans = [
        scanned("fine", score=0.3),
        scanned("app"),
        scanned("odd", "warn", 0.5),
        scanned("bad", "block", 0.9),
        scanned("odder", "warn", 0.6),
        scanned("finer", score=0.1),
    ]
    assert names(tree(*scans)) == ["bad", "odder", "odd", "fine", "finer"]


def test_a_dependency_has_what_explains_its_decision():
    finding = json.loads(_unfinished_report("one"))["findings"][0]
    findings = [finding | {"counted": True}, finding | {"counted": False}]
    notes = [*GENERAL_NOTES, ONE_PACKAGE_NOTE, SCAN_ONLY_NOTE, "A cached answer was used."]
    rule = {"id": "R-1", "score": 0.5, "description": "why"}
    risk = {"rules_fired": [rule], "reasons": ["rule R-1: why"]}
    changes = {"findings": findings, "limitations": notes, "duration_ms": 7}
    scan = scanned("one", "warn", 0.5, risk=risk, **changes)
    [found] = tree(scanned("app"), scan)["dependencies"]
    assert found == {
        "name": "one",
        "version": "1.0",
        "tarball_url": scan.package.url,
        "integrity": scan.package.integrity,
        "integrity_verified": True,
        "sha256": "0" * 64,
        "decision": {"action": "warn", "rule_id": "rule-for-one", "exception_id": None},
        "risk": {
            **{"score": 0.5, "band": "low", "complete": True, "incomplete_reasons": []},
            **{"rules_fired": [rule], "reasons": ["rule R-1: why"]},
        },
        "findings": findings[:1],
        "findings_total": 2,
        "limitations": ["A cached answer was used."],
        "duration_ms": 7,
    }


def test_the_report_no_longer_says_that_dependencies_were_not_scanned():
    app = scanned("app", limitations=[*GENERAL_NOTES, ONE_PACKAGE_NOTE, SCAN_ONLY_NOTE, "Own."])
    report = tree(app, scanned("one"))
    assert report["limitations"] == [
        *GENERAL_NOTES,
        "Each of the 2 packages of this install was scanned on its own. They were compared for "
        "files that one would change of another, not for what they do together.",
        SCAN_ONLY_NOTE,
        "Own.",
    ]
    assert not any("Each of" in note for note in tree(app)["limitations"])


def test_the_scans_are_not_changed():
    scans = [scanned("app"), scanned("one", "block")]
    before = copy.deepcopy(scans)
    report = tree(*scans)
    assert scans == before
    assert scans[0].report["decision"]["action"] == "allow"
    assert report["decision"]["action"] == "block"


def test_time_and_date_are_those_of_the_whole_run():
    late = scanned("one", generated_at="2026-12-26T12:05:00.000Z")
    report = tree(scanned("app"), late)
    assert report["generated_at"] == "2026-12-26T12:05:00.000Z"
    assert report["duration_ms"] == 1234


def test_the_policy_stage_says_what_was_decided():
    def policy_stage(*scans):
        [stage] = [s for s in tree(*scans)["stages"] if s["id"] == "policy"]
        return stage["detail"]

    assert policy_stage() == "allow: there is nothing to install"
    assert policy_stage(scanned("app"), scanned("one")) == "allow for each of 2 packages"
    assert policy_stage(scanned("app"), scanned("one", "warn"), scanned("two", "block")) == (
        "block by rule rule-for-two for two@1.0; 2 of 3 packages not allowed"
    )


# The terminal


def test_the_terminal_view_names_what_stopped_the_install():
    lost = {"complete": False, "incomplete_reasons": ["it hung"], "reasons": list("abcd")}
    text = render_text(tree(scanned("app"), scanned("one"), scanned("two", "warn", 0.5, risk=lost)))
    assert "Integrity: unknown verified against pypi.org\n" in text
    assert "Verdict:   WARN -> BLOCK" in text
    assert "           because of two@1.0\n" in text
    assert (
        "\n\nDependencies: 2 other packages in this install, 1 of them allowed\n"
        "  WARN     two@1.0  risk 0.50, band low, rule rule-for-two\n"
        "           incomplete: it hung\n"
        "           - a\n"
        "           - b\n"
        "           - c\n"
        "\n"
    ) in text
    assert "one@1.0" not in text


def test_a_package_that_was_not_found_was_not_installed_before():
    report = tree(kept=("app",))
    [stage] = [stage for stage in report["stages"] if stage["id"] == "resolution"]
    stage["status"] = "failed"
    assert "Integrity: not resolved\n" in render_text(report)
    report["stages"].remove(stage)
    assert "Integrity: not resolved\n" in render_text(report)


def test_a_package_that_was_scanned_was_not_installed_before():
    report = tree_sample_report()
    assert {"id": "resolution", "status": "ok"}.items() <= report["stages"][1].items()
    assert "Integrity: sha256 verified against pypi.org\n" in render_text(report)


def test_a_long_list_is_cut_and_says_so():
    scans = [scanned(f"p{n}", "warn") for n in range(13)]
    text = render_text(tree(scanned("app"), *scans))
    assert text.count("  WARN     p") == 10
    assert "  ... and 3 more (use --json)" in text
    assert "more (use --json)" not in render_text(tree(scanned("app"), *scans[:10]))


def test_a_dependency_cannot_paint_the_terminal():
    risk = {"reasons": ["exec (low) at a\x1b[2J\u202eb.py"]}
    text = render_text(tree(scanned("app"), scanned("one", "block", risk=risk)))
    assert "a\\x1b[2J\\u202eb.py" in text
    assert "\x1b" not in text and "\u202e" not in text


def test_a_scan_of_one_package_has_no_list_of_dependencies():
    run = scan_of_installed(ASKED, CONFIG, POLICY, "developer", now=NOW)
    report = build_report(run, CONFIG, POLICY)
    assert (report["dependencies"], report["already_installed"]) == (None, None)
    assert report["decision"]["decided_by"] is None
    assert report["decision"]["action"] == "warn"  # on its own, it is a package nobody looked at
    assert run.evaluation.identity == PackageIdentity("pip", "app", "unknown", "https://pypi.org")
    assert "Dependencies:" not in render_text(report)


# The sample


def test_the_sample_of_a_tree_is_current(monkeypatch):
    monkeypatch.chdir(ROOT)
    committed = json.loads(TREE_SAMPLE_PATH.read_text(encoding="utf-8"))
    fresh = json.loads(dump_report(tree_sample_report()))
    committed["tool"]["version"] = fresh["tool"]["version"]

    def without_bytes(report):
        """Without what depends on the zlib that compressed the wheels."""
        for package in (report["package"], *report["dependencies"]):
            package |= dict.fromkeys(("integrity", "sha256", "size_bytes"))
        for stage in report["stages"]:
            stage["detail"] = "" if stage["id"] in ("acquisition", "integrity") else stage["detail"]
        return report

    assert without_bytes(fresh) == without_bytes(committed), (
        "rebuild it: python -m tests.fixtures.report_sample"
    )


def test_the_sample_of_a_tree_has_the_form_of_a_scan_report():
    report = json.loads((ROOT / TREE_SAMPLE_PATH).read_text(encoding="utf-8"))
    assert list(report)[: len(TOP_LEVEL)] == TOP_LEVEL
    assert [stage["id"] for stage in report["stages"]] == list(STAGE_IDS)
    assert {stage["status"] for stage in report["stages"]} <= STAGE_STATUSES
    actions = {found["name"]: found["decision"]["action"] for found in report["dependencies"]}
    assert actions == {"sample-start": "block", "sample-gone": "warn", "sample-fine": "allow"}
    assert report["decision"]["decided_by"] == {"name": "sample-start", "version": "1.0"}
    assert report["already_installed"] == ["sample-old"]
