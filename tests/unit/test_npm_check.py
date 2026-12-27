"""After an install every planned package is there as it was scanned, and nothing else is new."""

import json
import shutil

import pytest

from boomstack.acquisition.integrity import compute_sri
from boomstack.installers.npm_check import confirm, left_out, look_at, would_be_kept
from tests.fixtures.npm_registry import link_folder, write_project
from tests.fixtures.npm_trees import RECORD, entry, install_as_npm, put, read, replace, scans_of

APP, HELPER, USED = (f"node_modules/{name}" for name in ("app-lib", "helper", "used"))
OPTIONAL = {"node_modules/maybe": entry("maybe", optional=True)}


@pytest.fixture
def project(tmp_path):
    """One where an older helper is installed, and a package that stays."""
    put(tmp_path / "app", {HELPER: entry("helper", "0.9.0"), USED: entry("used")})
    return tmp_path / "app"


def install(project, packages=None, change=lambda project, record: None, spec="app-lib"):
    """What the check says about an install that ``change`` has a part in."""
    packages = {HELPER: entry("helper"), USED: entry("used"), **(packages or {})}
    plan = read(packages, project, spec)
    before = look_at(project, plan)
    install_as_npm(project, plan, change)
    return confirm(project, plan, scans_of(plan), before, look_at(project, plan))


def test_all_that_was_planned_is_there(project):
    found = install(project)
    assert (found.check.status, found.unscanned) == ("passed", 0)
    assert found.check.detail == "all 2 packages are in place, and no other package has changed"
    app = entry("app-lib")
    assert (found.check.lock_version, found.check.lock_integrity) == ("1.0.0", app["integrity"])


def test_one_package_is_there(tmp_path):
    put(tmp_path / "app", {USED: entry("used"), HELPER: entry("helper")})
    found = install(tmp_path / "app")
    assert found.check.detail == "1 package is in place, and no other package has changed"


def test_what_npm_may_add_by_itself(project):
    """Folders of the project, links to them, and what came inside an archive that was scanned."""
    link = {"resolved": "parts/one", "link": True}
    inner = "node_modules/outer/node_modules/inner"
    packages = {
        "node_modules/one": link,
        "parts/one": {"version": "1.0.0"},
        "parts/one/node_modules/deep": entry("deep"),
        "node_modules/outer": entry("outer", bundleDependencies=["inner"]),
        inner: {"version": "1.0.0", "inBundle": True},
    }

    def change(project, record):
        record[f"{inner}/node_modules/more"] = {"version": "1.0.0"}

    assert install(project, packages, change).check.status == "passed"


def without(place):
    def change(project, record):
        del record[place]
        shutil.rmtree(project / place)

    return change


def not_replaced(place):
    def change(project, record):
        shutil.rmtree(project / place)
        [old] = [f for f in project.parent.glob("old-*") if place.endswith(name_in(f))]
        old.rename(project / place)

    return change


def name_in(folder):
    return json.loads((folder / "package.json").read_text())["name"]


def recorded(place, **fields):
    def change(project, record):
        record[place] = {**record.get(place, {}), **fields}

    return change


def written(path):
    def change(project, record):
        (project / path).parent.mkdir(parents=True, exist_ok=True)
        (project / path).write_text("changed")

    return change


def only_a_link(project, record):
    (project / HELPER).rename(project.parent / "elsewhere")
    link_folder(project / HELPER, project.parent / "elsewhere")


def with_a_link_in_it(project, record):
    link_folder(project / HELPER / "lib", project.parent)


def not_a_folder(project, record):
    shutil.rmtree(project / HELPER)
    (project / HELPER).write_text("")


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        (without(APP), "npm did not install app-lib@1.0.0"),
        (without(HELPER), "npm did not install helper@1.0.0"),
        (lambda project, record: record.pop(HELPER), "npm did not install helper@1.0.0"),
        (lambda p, record: record.update({HELPER: 1}), "npm did not install helper@1.0.0"),
        (lambda project, record: shutil.rmtree(project / APP), "did not install app-lib@1.0.0"),
        (only_a_link, "npm did not install helper@1.0.0"),
        (not_a_folder, "npm did not install helper@1.0.0"),
        (not_replaced(HELPER), "npm kept a folder that was there before for helper@1.0.0"),
        (recorded(HELPER, version="1.0.1"), "another file than the scanned one for helper@1.0.0"),
        (recorded(HELPER, integrity=compute_sri(b"x")), "another file than the scanned one"),
        (recorded(HELPER, integrity=None), "another file than the scanned one"),
        (recorded(HELPER, integrity=compute_sri(b"x", "sha1")), "another file than the scanned"),
        (recorded(HELPER, resolved="https://x.example/a.tgz"), "another file than the scanned"),
        (recorded(HELPER, name="other"), "another file than the scanned one"),
        (recorded(HELPER, link=True), "another file than the scanned one"),
        (written(f"{HELPER}/package.json"), "another file than the scanned one for helper@1.0.0"),
        (written(f"{HELPER}/new.js"), "another file than the scanned one for helper@1.0.0"),
        (written(f"{HELPER}/node_modules/new/index.js"), "another file than the scanned one"),
        (written(f"{HELPER}/node_modules/.bin/new"), None),  # npm makes these by itself
        (written(f"{HELPER}/lib/.bin/new"), "another file than the scanned one"),
        (with_a_link_in_it, "another file than the scanned one for helper@1.0.0"),
    ],
)
def test_a_planned_package_has_to_be_there_as_it_was_scanned(project, change, problem):
    found = install(project, change=change)
    assert (found.check.status, found.unscanned) == ("failed" if problem else "passed", 0)
    assert (problem or "all 2 packages are in place") in found.check.detail


NEW = "node_modules/new"


@pytest.mark.parametrize(
    ("change", "place"),
    [
        (recorded(NEW, **entry("new")), NEW),
        (recorded(NEW, version="1.0.0"), NEW),
        (recorded(NEW, resolved="parts/new", link=True), NEW),
        (recorded("parts/one/node_modules/new", version="1.0.0"), "parts/one/node_modules/new"),
        (recorded(f"{HELPER}/node_modules/new", **entry("new")), f"{HELPER}/node_modules/new"),
        (lambda project, record: record.update({NEW: None}), NEW),
        (lambda project, record: replace(project, USED, "1.0.0"), USED),
        (without(USED), None),  # npm can remove what nothing needs
        (recorded(USED, version="1.0.1"), USED),
        (recorded("node_modules/one", resolved="parts/two"), "node_modules/one"),
    ],
)
def test_nothing_else_may_be_new(project, change, place):
    link = {"resolved": "parts/one", "link": True}
    found = install(project, {"node_modules/one": link, "parts/one": {}}, change)
    if place is None:
        assert found.check.status == "passed"
    else:
        assert (found.check.status, found.unscanned) == ("failed", 1)
        expected = f"{place} changed at the same time and was not scanned"
        assert found.check.detail == expected


@pytest.mark.parametrize("reason", ["optional", "extraneous"])
def test_what_nothing_needs_can_be_left_out(project, reason):
    maybe = {"node_modules/maybe": entry("maybe", **{reason: True})}
    found = install(project, maybe, without("node_modules/maybe"))
    assert found.check.status == "passed"
    assert "npm left out maybe@1.0.0, which the others can do without" in found.check.detail
    assert install(project, maybe).check.status == "passed"


@pytest.mark.parametrize(
    "change",
    [
        lambda project, record: record.pop("node_modules/maybe"),
        lambda project, record: shutil.rmtree(project / "node_modules/maybe"),
    ],
)
def test_an_optional_package_is_there_or_it_is_not(project, change):
    found = install(project, OPTIONAL, change)
    assert (found.check.status, found.check.detail) == (
        "failed",
        "npm did not install maybe@1.0.0",
    )


def test_the_package_that_was_asked_for_is_never_left_out(project):
    found = install(project, OPTIONAL, without("node_modules/maybe"), spec="maybe")
    assert (found.check.status, found.check.lock_version) == ("failed", None)


def test_without_a_record_nothing_is_confirmed(project):
    plan = read({}, project)
    before = look_at(project, plan)
    (project / RECORD).unlink()
    found = confirm(project, plan, scans_of(plan), before, look_at(project, plan))
    assert found.check.status == "skipped"


def test_a_folder_that_npm_would_keep_is_known_before(project):
    packages = {HELPER: entry("helper"), USED: entry("used"), **OPTIONAL}
    plan = read(packages, project)
    assert would_be_kept(plan, look_at(project, plan)) == []  # it has another version there
    assert left_out(plan, look_at(project, plan)) == ["maybe@1.0.0"]

    write_project(project / USED, {"name": "used", "version": "6.6.6"})
    plan = read(packages, project)
    assert would_be_kept(plan, look_at(project, plan)) == ["used@1.0.0"]
    (project / RECORD).unlink()
    plan = read(packages, project)
    assert would_be_kept(plan, look_at(project, plan)) == ["helper@1.0.0", "used@1.0.0"]
