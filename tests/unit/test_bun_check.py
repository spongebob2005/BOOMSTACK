"""After an install every planned package is there as it was scanned, and nothing else is new."""

import shutil

import pytest

from boomstack.installers.bun_check import confirm, in_the_way, is_in_every_place, left_out, look_at
from tests.fixtures.bun import HASH, release
from tests.fixtures.bun_trees import (
    content_of,
    install_as_bun,
    plan_for,
    put,
    put_package,
    scans_of,
)
from tests.fixtures.npm_registry import link_folder

APP, HELPER, USED = (f"node_modules/{name}" for name in ("app-lib", "helper", "used"))
PACKAGES = {
    "app-lib": release("app-lib", dependencies={"helper": "*", "used": "*"}),
    "helper": release("helper"),
    "used": release("used"),
}
ROOT = {"root": {"dependencies": {"app-lib": "1.0.0"}}}


@pytest.fixture
def project(tmp_path):
    """One where an older helper is installed, and a package that stays."""
    project = tmp_path / "app"
    put_package(project, HELPER, "0.9.0")
    put_package(project, USED)
    return project


def install(project, packages=None, change=lambda project: None, contents=None, **fields):
    """What the check says about an install after which ``change`` happened."""
    plan = plan_for(project, PACKAGES | (packages or {}), **(ROOT | fields))
    before = look_at(project, plan)
    install_as_bun(project, plan, contents)
    change(project)
    return confirm(project, plan, scans_of(plan, contents), before, look_at(project, plan))


def test_all_that_was_planned_is_there(project):
    found = install(project)
    assert (found.check.status, found.unscanned) == ("passed", 0)
    assert found.check.detail == "all 2 packages are in place, and no other package has changed"
    assert (found.check.lock_version, found.check.lock_integrity) == ("1.0.0", HASH)


def test_one_package_is_there(project):
    put_package(project, HELPER)
    found = install(project)
    assert found.check.detail == "1 package is in place, and no other package has changed"


def moved(place, target):
    def change(project):
        (project / target).parent.mkdir(parents=True, exist_ok=True)
        (project / place).rename(project / target)

    return change


def copied(place, target):
    def change(project):
        shutil.copytree(project / place, project / target)

    return change


def linked(place, target):
    """A link to a folder, which is in the project unless it is a whole path."""

    def change(project):
        (project / place).parent.mkdir(parents=True, exist_ok=True)
        link_folder(project / place, project / target)

    return change


def written(path, content=b""):
    return lambda project: put(project, {path: content})


@pytest.mark.parametrize(
    "change",
    [
        moved(HELPER, f"{APP}/node_modules/helper"),
        copied(HELPER, f"{APP}/node_modules/helper"),
        linked("node_modules/again", HELPER),
        linked("node_modules/again", USED),
        written("node_modules/.bin/tool"),
        written("node_modules/.cache/tool/package.json"),
        lambda project: (project / "node_modules/@team/empty").mkdir(parents=True),
        lambda project: (project / "node_modules/empty").mkdir(),
        written("src/node_modules.js"),
    ],
)
def test_where_a_scanned_package_lies_makes_no_difference(project, change):
    assert install(project, change=change).check.status == "passed"


def removed(place):
    return lambda project: shutil.rmtree(project / place)


def as_before(project):
    shutil.rmtree(project / HELPER)
    put_package(project, HELPER, "0.9.0")


def only_a_link(project):
    (project / HELPER).rename(project.parent / "elsewhere")
    link_folder(project / HELPER, project.parent / "elsewhere")


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        (removed(APP), "Bun did not install app-lib@1.0.0"),
        (removed(HELPER), "Bun did not install helper@1.0.0"),
        (as_before, "another file than the scanned one for helper@1.0.0"),
        (written(f"{HELPER}/index.js", b"other"), "another file than the scanned one for helper"),
        (written(f"{HELPER}/new.js"), "another file than the scanned one for helper@1.0.0"),
        (written(f"{HELPER}/logo.png", b"more bytes"), "another file than the scanned one for"),
        (lambda project: (project / HELPER / "package.json").unlink(), "another file than the"),
        (linked(f"{HELPER}/more", USED), "another file than the scanned one for helper@1.0.0"),
        (
            written(f"{HELPER}/package.json", content_of("app-lib")["package.json"]),
            "another file than the scanned one for helper@1.0.0",
        ),
    ],
)
def test_a_planned_package_has_to_be_there_as_it_was_scanned(project, change, problem):
    found = install(project, change=change)
    assert (found.check.status, found.unscanned) == ("failed", 0)
    assert problem in found.check.detail


def test_a_package_that_became_a_link_was_not_installed(project):
    found = install(project, change=only_a_link)
    assert (found.check.status, found.unscanned) == ("failed", 1)
    assert "Bun did not install helper@1.0.0" in found.check.detail


def test_a_folder_that_was_kept_is_named(project):
    plan = plan_for(project, PACKAGES)
    before = look_at(project, plan)
    put_package(project, APP)
    found = confirm(project, plan, scans_of(plan), before, look_at(project, plan))
    assert found.check.detail == "Bun kept a folder that was there before for helper@1.0.0"


NEW = "node_modules/new"


@pytest.mark.parametrize(
    ("change", "place"),
    [
        (lambda project: put_package(project, NEW), NEW),
        (lambda project: put_package(project, f"{HELPER}/{NEW}"), f"{HELPER}/{NEW}"),
        (lambda project: put_package(project, "node_modules/@team/new"), "node_modules/@team/new"),
        (written(f"{NEW}/index.js"), NEW),
        (written(f"{NEW}.js"), f"{NEW}.js"),
        (written(f"{HELPER}/node_modules/new.js"), f"{HELPER}/node_modules/new.js"),
        (written(f"{USED}/index.js", b"other"), None),  # what Bun does not write to
        (written(f"{USED}/package.json", b"{}"), USED),
        (moved(APP, NEW), NEW),
        (linked(NEW, "src"), NEW),
        (linked(NEW, "node_modules"), NEW),
        (linked(NEW, "../elsewhere"), NEW),
    ],
)
def test_nothing_else_may_be_new(project, change, place):
    put_package(project, "src/node_modules/old")
    put(project.parent, {"elsewhere/package.json": b"{}"})
    found = install(project, change=change)
    if place is None:
        assert found.check.status == "passed"
    else:
        assert (found.check.status, found.unscanned) == ("failed", 1)
        assert f"{place} changed at the same time and was not scanned" in found.check.detail


def test_nothing_else_may_be_new_in_a_workspace(project):
    place = "parts/one/node_modules/new"
    own = {"one": ["one@workspace:parts/one"]}
    put_package(project, "parts/one/node_modules/old")
    assert install(project, own).check.status == "passed"
    found = install(project, own, lambda project: put_package(project, place))
    assert found.check.detail == f"{place} changed at the same time and was not scanned"


def test_a_package_that_was_in_place_has_to_stay(project):
    found = install(project, change=removed(USED))
    assert (found.check.status, found.check.detail) == ("failed", f"Bun removed {USED}")
    # It can also be only a link.
    put_package(project, "elsewhere", name="used")
    link_folder(project / USED, project / "elsewhere")
    assert install(project).check.status == "passed"


def test_what_nothing_needs_any_more_can_go(project):
    put_package(project, "node_modules/unused")
    assert install(project, change=removed("node_modules/unused")).check.status == "passed"


def bundling(*names):
    inner = {}
    for name in names:
        inner |= {f"node_modules/{name}/{path}": data for path, data in content_of(name).items()}
    return {"helper": content_of("helper", more=inner)}


def test_packages_that_came_inside_a_scanned_archive(project):
    contents, inner = bundling("in", "in/node_modules/deep"), f"{HELPER}/node_modules/in"
    assert install(project, contents=contents).check.status == "passed"
    for path, place in (
        (f"{inner}/index.js", inner),
        (f"{inner}/node_modules/deep/index.js", f"{inner}/node_modules/deep"),
        (f"{inner}/node_modules/more/index.js", f"{inner}/node_modules/more"),
    ):
        shutil.rmtree(project / HELPER)
        found = install(project, contents=contents, change=written(path, b"other"))
        assert found.check.status == "failed"
        assert place in found.check.detail
    # Another package with the same name is not the one that came along.
    shutil.rmtree(project / HELPER)
    found = install(project, contents=contents, change=copied(inner, "node_modules/in"))
    assert found.check.detail.startswith("node_modules/in, ")


def test_a_planned_package_can_be_the_one_that_another_brought(project):
    """Older versions then do not download it."""
    contents = bundling("part")
    part = {"part": release("part")}
    found = install(project, part, removed("node_modules/part"), contents)
    assert found.check.status == "passed"


def test_a_planned_package_that_another_brought_can_have_more_in_it(project):
    contents, inner = bundling("part", "part/node_modules/deep"), f"{HELPER}/node_modules/part"
    part = {"part": release("part")}
    assert install(project, part, contents=contents).check.status == "passed"
    shutil.rmtree(project / HELPER)
    other = written(f"{inner}/node_modules/deep/index.js", b"other")
    assert install(project, part, other, contents).check.status == "failed"


def test_what_only_bundled_packages_need_can_be_left_out(project):
    packages = {
        "helper": release("helper", dependencies={"in": "*"}),
        "helper/in": release("in", dependencies={"far": "*"}, bundled=True),
        "far": release("far", dependencies={"behind": "*"}),
        "behind": release("behind"),
    }

    def as_bun(project):
        removed("node_modules/far")(project)
        removed("node_modules/behind")(project)

    found = install(project, packages, as_bun, bundling("in"))
    assert found.check.status == "passed", found.check.detail
    assert "Bun left out far@1.0.0, behind@1.0.0, which" in found.check.detail


@pytest.mark.parametrize(
    "change",
    [
        {},
        {"node_modules/mine/index.js": b"other"},
        {"node_modules/mine/node_modules/in/index.js": b"other"},
    ],
)
def test_folders_of_the_project(project, change):
    own = {
        "one": ["one@workspace:parts/one"],
        "mine": ["mine@file:own", {}],
        "one/helper": release("helper", "2.0.0"),
    }
    put_package(project, "parts/one", name="one")
    put_package(project, "own", name="mine")
    put_package(project, "own/node_modules/in")

    def as_bun(project):
        linked("node_modules/one", "parts/one")(project)
        copied("own", "node_modules/mine")(project)
        put(project, change)

    found = install(project, own, as_bun, workspaces=("parts/one",))
    assert (project / "parts/one/node_modules/helper").is_dir()
    if not change:
        assert found.check.status == "passed", found.check.detail
    else:
        assert found.check.status == "failed"
        assert "node_modules/mine" in found.check.detail


# Optional packages


OPTIONAL = {"maybe": release("maybe")}
MAYBE = "node_modules/maybe"
WITH_MAYBE = {
    "app-lib": release("app-lib", dependencies={"helper": "*"}, optionalDependencies={"maybe": "*"})
}


def test_optional_packages_can_be_left_out(project):
    found = install(project, WITH_MAYBE | OPTIONAL, removed(MAYBE))
    assert found.check.status == "passed"
    assert "Bun left out maybe@1.0.0, which the others can do without" in found.check.detail
    plan = plan_for(project, PACKAGES | WITH_MAYBE | OPTIONAL, **ROOT)
    assert left_out(project, plan, look_at(project, plan)) == ["maybe@1.0.0"]


def test_an_optional_package_that_is_there_is_the_scanned_one(project):
    found = install(project, WITH_MAYBE | OPTIONAL, written(f"{MAYBE}/index.js", b"other"))
    assert "another file than the scanned one for maybe@1.0.0" in found.check.detail


def test_the_package_that_was_asked_for_is_never_left_out(project):
    root = {"optionalDependencies": {"maybe": "1.0.0"}}
    found = install(project, OPTIONAL, removed(MAYBE), spec="maybe", root=root)
    assert (found.check.status, found.check.lock_version) == ("failed", None)
    assert found.check.detail == "Bun did not install maybe@1.0.0"


def test_a_package_can_be_missing_in_one_of_its_places(project):
    put_package(project, f"{USED}/node_modules/part")
    packages = PACKAGES | {"used/part": release("part"), "helper/part": release("part")}
    plan = plan_for(project, packages)
    install_as_bun(project, plan)
    assert is_in_every_place(project, plan, look_at(project, plan))
    place = f"{HELPER}/node_modules/part"
    shutil.rmtree(project / place)
    assert not is_in_every_place(project, plan, look_at(project, plan))
    put_package(project, place, "2.0.0")
    assert not is_in_every_place(project, plan, look_at(project, plan))


# What is known before


def hindrance(project, packages=None, **fields):
    plan = plan_for(project, PACKAGES | (packages or {}), **fields)
    return in_the_way(project, plan, scans_of(plan), look_at(project, plan))


def test_nothing_is_in_the_way_of_a_usual_install(project):
    assert hindrance(project) is None
    shutil.rmtree(project / "node_modules")
    assert hindrance(project) is None


def test_folders_that_bun_would_keep_are_in_the_way(project):
    own = {"mine": ["mine@file:own", {}], "mine/part": release("part")}
    place = "node_modules/mine/node_modules/part"  # Bun makes the copy again, or it does not
    put_package(project, place)
    assert hindrance(project, own) is None
    put(project, {f"{place}/index.js": b"other"})
    found = hindrance(project, own)
    assert "folders for part@1.0.0 with other files than those that were scanned" in found
    put_package(project, place, "0.9.0")
    assert hindrance(project, own) is None


@pytest.mark.parametrize(
    "place", ["node_modules", "node_modules/@team", "node_modules/used", "parts/one/node_modules"]
)
def test_bun_must_not_follow_a_link_out_of_the_project(project, place):
    packages = {
        "@team/x": release("@team/x"),
        "used/part": release("part"),
        "one": ["one@workspace:parts/one"],
        "one/part": release("part", "2.0.0"),
    }
    for folder in ("node_modules/@team/y", "parts/one/node_modules/z"):
        put_package(project, folder)
    assert hindrance(project, packages) is None
    (project / place).rename(project.parent / "elsewhere")
    link_folder(project / place, project.parent / "elsewhere")
    found = hindrance(project, packages)
    assert found.startswith(f"{place} is only a link to another folder, which Bun could change")


def test_a_link_that_bun_would_take_for_the_package_is_in_the_way(project):
    own = {"mine": ["mine@file:own", {}], "mine/part": release("part")}
    place = "node_modules/mine/node_modules/part"
    put_package(project, "elsewhere", name="part")
    linked(place, "elsewhere")(project)
    found = hindrance(project, own)
    assert found.startswith(f"{place} is only a link to another folder, which Bun could keep")
    put_package(project, "elsewhere", "0.9.0", name="part")
    assert hindrance(project, own) is None


# The isolated layout


def store(name, version="1.0.0", more=""):
    return f"node_modules/.bun/{name}@{version}{more}/node_modules/{name}"


@pytest.fixture
def isolated(tmp_path):
    project = tmp_path / "app"
    put_package(project, store("used"))
    return project


def test_the_isolated_layout(isolated):
    peers = {"helper": release("helper", peerDependencies={"used": "*"})}

    def change(project):
        moved(store("helper"), store("helper", more="+0123abcd"))(project)
        linked(APP, store("app-lib"))(project)
        linked("node_modules/.bun/node_modules/used", store("used"))(project)
        linked("node_modules/.bun/app-lib@1.0.0/node_modules/used", store("used"))(project)

    found = install(isolated, peers, change)
    assert found.check.status == "passed", found.check.detail
    assert found.check.lock_version == "1.0.0"
    plan = plan_for(isolated, PACKAGES | peers)
    assert is_in_every_place(isolated, plan, look_at(isolated, plan))


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        (written(f"{store('helper')}/index.js", b"x"), "another file than the scanned one for"),
        (
            lambda project: put_package(project, store("new")),
            f"{store('new')} changed at the same time",
        ),
        (
            linked("node_modules/.bun/app-lib@1.0.0/node_modules/more", "../elsewhere"),
            "node_modules/.bun/app-lib@1.0.0/node_modules/more changed at the same time",
        ),
        (removed("node_modules/.bun/helper@1.0.0"), "Bun did not install helper@1.0.0"),
    ],
)
def test_nothing_else_may_be_new_in_the_isolated_layout(isolated, change, problem):
    put(isolated.parent, {"elsewhere/package.json": b"{}"})
    found = install(isolated, change=change)
    assert found.check.status == "failed"
    assert problem in found.check.detail


def test_in_the_isolated_layout_no_folder_may_be_a_link(isolated):
    assert hindrance(isolated) is None
    (isolated / store("used")).rename(isolated.parent / "elsewhere")
    link_folder(isolated / store("used"), isolated.parent / "elsewhere")
    assert hindrance(isolated).startswith(f"{store('used')} is only a link to another folder")


def test_a_folder_of_a_package_with_peers_is_kept_only_with_its_files(isolated):
    peers = {"helper": release("helper", peerDependencies={"used": "*"})}
    place = store("helper", more="+0123abcd")
    put_package(isolated, place, name="helper")
    assert hindrance(isolated, peers) is None
    put(isolated, {f"{place}/index.js": b"other"})
    assert "folders for helper@1.0.0 with other files" in hindrance(isolated, peers)
