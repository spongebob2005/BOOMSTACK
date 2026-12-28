"""Everything an install would put into node_modules is in the plan, or npm's answer is refused."""

import json
import os
import shutil
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from boomstack.acquisition.integrity import compute_sri
from boomstack.ecosystems.npm.spec import parse_spec
from boomstack.installers import npm as npm_installer
from boomstack.installers import npm_plan
from boomstack.installers.gate import InstallError
from boomstack.installers.node_project import Platform
from boomstack.installers.npm import Npm, find_npm
from boomstack.installers.npm_plan import folder_id, plan_install
from boomstack.installers.npm_resolve import ResolvedTree
from tests.fixtures.npm_registry import (
    HAS_NPM,
    LocalRegistry,
    changed_by,
    environment,
    files_below,
    install,
    installed_folders,
    link_folder,
    serving,
    write_project,
)
from tests.fixtures.npm_trees import REGISTRY, entry, labels, put, read

HERE, OTHER = Platform("win32", "x64"), {"os": ["linux"], "optional": True}


# What is planned


def test_one_package_in_several_folders_is_scanned_once():
    deep = "node_modules/@team/lib/node_modules/helper"
    plan = read(
        {
            "node_modules/@team/lib": entry("@team/lib"),
            deep: entry("helper", "2.0.0"),
            "node_modules/helper": entry("helper"),
            "node_modules/last/node_modules/helper": entry("helper", "2.0.0"),
            "node_modules/last": entry("last"),
        }
    )
    expected = ["app-lib@1.0.0", "@team/lib@1.0.0", "helper@2.0.0", "helper@1.0.0", "last@1.0.0"]
    assert labels(plan) == expected
    assert plan.install.requested.name == "app-lib"
    assert [package.requested for package in plan.install.packages] == [True, *[False] * 4]
    assert plan.places[deep] is plan.places["node_modules/last/node_modules/helper"]
    assert len(plan.places) == 6
    assert plan.places["node_modules/@team/lib"].file_name == "lib-1.0.0.tgz"
    assert plan.install.installer == "npm 11.0.0"
    assert (plan.install.kept, plan.install.elsewhere, plan.replaced) == ((), (), {})


def test_an_alias_is_the_package_it_stands_for():
    plan = read({"node_modules/al": entry("helper", name="helper")})
    assert plan.places["node_modules/al"].name == "helper"


def test_the_same_version_with_another_content_is_another_package():
    other = entry("helper", integrity=compute_sri(b"other"))
    plan = read(
        {"node_modules/helper": entry("helper"), "node_modules/x/node_modules/helper": other}
    )
    assert labels(plan) == ["app-lib@1.0.0", "helper@1.0.0", "helper@1.0.0"]


# In place


def test_what_is_in_place_is_not_scanned_again(tmp_path):
    needs = {"dependencies": {"used": "1"}, "optionalDependencies": {"also": "1", "missing": "1"}}
    installed = {f"node_modules/{name}": entry(name) for name in ("used", "also", "unrelated")}
    put(tmp_path, installed)
    plan = read({**installed, "node_modules/app-lib": entry("app-lib", **needs)}, tmp_path)
    assert labels(plan) == ["app-lib@1.0.0"]
    assert plan.install.kept == ("also", "used")


def test_the_package_itself_can_be_in_place(tmp_path):
    put(tmp_path, {"node_modules/app-lib": entry("app-lib")})
    plan = read({}, tmp_path)
    assert (plan.install.packages, plan.install.kept) == ((), ("app-lib",))
    assert plan.install.requested is None


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="there are no named pipes")
def test_a_record_that_is_a_pipe_is_never_opened(tmp_path):
    (tmp_path / "node_modules").mkdir()
    os.mkfifo(tmp_path / "node_modules" / ".package-lock.json")
    assert npm_plan.read_record(tmp_path) == {}


def test_replaced_versions_are_known(tmp_path):
    put(tmp_path, {"node_modules/helper": entry("helper", "0.9.0")})
    plan = read({"node_modules/helper": entry("helper")}, tmp_path)
    assert plan.replaced == {plan.places["node_modules/helper"]: ("0.9.0",)}
    (tmp_path / "node_modules" / ".package-lock.json").unlink()
    same = read({"node_modules/helper": entry("helper", "0.9.0")}, tmp_path)
    assert labels(same) == ["app-lib@1.0.0", "helper@0.9.0"]
    assert same.replaced == {}


@pytest.mark.parametrize(
    "change",
    [
        lambda project, record: record.unlink(),
        lambda project, record: record.write_text("{oops"),
        lambda project, record: record.write_text('{"packages": {"node_modules/helper": 1}}'),
        lambda project, record: shutil.rmtree(project / "node_modules" / "helper"),
        lambda project, record: write_project(
            project / "node_modules" / "helper", {"version": "1.0.1"}
        ),
        lambda project, record: (project / "node_modules/helper/package.json").write_text("{oops"),
        lambda project, record: put(project, {"node_modules/helper": entry("helper", "1.0.1")}),
        lambda project, record: put(
            project, {"node_modules/helper": entry("helper", integrity=compute_sri(b"other"))}
        ),
        lambda project, record: put(
            project, {"node_modules/helper": entry("helper", integrity=None)}
        ),
        lambda project, record: put(
            project, {"node_modules/helper": entry("helper", name="another")}
        ),
    ],
)
def test_what_is_not_certain_to_be_in_place_is_scanned(tmp_path, change):
    packages = {"node_modules/helper": entry("helper")}
    put(tmp_path, packages)
    assert labels(read(packages, tmp_path)) == ["app-lib@1.0.0"]
    change(tmp_path, tmp_path / "node_modules" / ".package-lock.json")
    assert labels(read(packages, tmp_path)) == ["app-lib@1.0.0", "helper@1.0.0"]


@pytest.mark.parametrize("linked", ["node_modules", "node_modules/@team", "node_modules/@team/lib"])
def test_a_link_is_not_a_package_in_place(tmp_path, linked):
    project, packages = tmp_path / "app", {"node_modules/@team/lib": entry("@team/lib")}
    put(project, packages)
    before = folder_id(project, "node_modules/@team/lib")
    assert before
    assert labels(read(packages, project)) == ["app-lib@1.0.0"]
    (project / linked).rename(tmp_path / "elsewhere")
    link_folder(project / linked, tmp_path / "elsewhere")
    assert (project / "node_modules/@team/lib/package.json").exists()
    assert folder_id(project, "node_modules/@team/lib") is None
    assert labels(read(packages, project)) == ["app-lib@1.0.0", "@team/lib@1.0.0"]


# For other systems


@pytest.mark.parametrize(
    ("fields", "here"),
    [
        ({}, True),
        ({"os": ["win32"], "cpu": ["x64"]}, True),
        ({"os": "win32"}, True),
        ({"os": ["linux", "win32"]}, True),
        ({"os": ["!linux"]}, True),
        ({"os": ["any"]}, True),
        ({"os": []}, True),
        ({"os": [1]}, True),
        ({"libc": ["musl"]}, True),
        ({"os": ["linux"]}, False),
        ({"os": "linux"}, False),
        ({"os": ["!win32"]}, False),
        ({"os": ["!win32", "win32"]}, False),
        ({"os": ["!linux", "darwin"]}, False),
        ({"os": ["win32"], "cpu": ["arm64"]}, False),
    ],
)
def test_optional_packages_for_other_systems_are_left_out(fields, here):
    plan = read({"node_modules/native": entry("native", optional=True, **fields)})
    assert plan.install.elsewhere == (() if here else ("native@1.0.0",))
    assert ("native@1.0.0" in labels(plan)) == here


def test_only_optional_ones_and_only_on_a_known_system():
    native = entry("native", **OTHER)
    assert "native@1.0.0" in labels(read({"node_modules/native": native}, platform=None))
    needed = {"node_modules/native": native | {"optional": False}}
    assert "native@1.0.0" in labels(read(needed))


# Bundled


def bundled_in(outer: str, *names: str, **more) -> dict:
    inside = {f"node_modules/{outer}/node_modules/{name}": {"version": "1.0.0"} for name in names}
    return {f"node_modules/{outer}": entry(outer, **more), **inside}


def test_bundled_packages_are_part_of_the_one_around_them():
    packages = bundled_in("outer", "one", "two", "deep", bundleDependencies=["one"])
    packages["node_modules/outer/node_modules/one"]["dependencies"] = {"two": "1", "deep": "1"}
    inner = "node_modules/outer/node_modules/one/node_modules/deep"
    packages[inner] = packages.pop("node_modules/outer/node_modules/deep")
    assert labels(read(packages)) == ["app-lib@1.0.0", "outer@1.0.0"]


@pytest.mark.parametrize("names", [None, [], ["two"], [1], True])
def test_a_package_that_only_calls_itself_bundled_is_refused(names):
    packages = bundled_in("outer", "one", bundleDependencies=names)
    packages["node_modules/outer/node_modules/one"]["inBundle"] = True
    with pytest.raises(ValueError, match=r"does not say where one@1.0.0 comes from"):
        read(packages)


def test_only_what_is_inside_the_archive_is_bundled():
    packages = bundled_in("outer", "one", bundleDependencies=["one"])
    packages["node_modules/outer/node_modules/one"]["dependencies"] = {"loose": "1"}
    packages["node_modules/loose"] = {"version": "1.0.0"}
    with pytest.raises(ValueError, match=r"does not say where loose@1.0.0 comes from"):
        read(packages)


def test_a_bundled_package_with_an_address_is_scanned_as_well():
    packages = bundled_in("outer", bundleDependencies=["one"])
    packages["node_modules/outer/node_modules/one"] = entry("one")
    assert labels(read(packages)) == ["app-lib@1.0.0", "outer@1.0.0", "one@1.0.0"]


# From elsewhere


@pytest.mark.parametrize(
    ("resolved", "message"),
    [
        ("git+ssh://git@github.com/a/b.git#" + "0" * 40, "from a source repository, not from"),
        ("https://x.example/one.tgz", r"from https://x\.example/one\.tgz, not from"),
        ("http://registry.example/one/-/one-1.0.0.tgz", "not from https://registry"),
        (f"{REGISTRY}.evil.example/one.tgz", "not from https://registry"),
        ("file:../one.tgz", r"from file:\.\./one\.tgz, not from"),
        (f"{REGISTRY}/one", "is not that of a package"),
        (f"{REGISTRY}/one.tgz?x=1.tgz", "is not that of a package"),
        (f"{REGISTRY}/../one.tgz", "is not that of a package"),
        (f"{REGISTRY}/one\n.tgz", "is not that of a package"),
        (None, "does not say where one@1.0.0 comes from"),
        (7, "does not say where one@1.0.0 comes from"),
    ],
)
def test_only_files_of_the_registry_are_planned(tmp_path, resolved, message):
    packages = {"node_modules/one": entry("one", resolved=resolved)}
    with pytest.raises(ValueError, match=message):
        read(packages, tmp_path)
    # The project had it before, so this install does not bring it.
    put(tmp_path, packages)
    assert labels(read(packages, tmp_path)) == ["app-lib@1.0.0"]


def test_a_repository_in_place_has_no_hash(tmp_path):
    source = {"version": "1.0.0", "resolved": "git+ssh://git@x.example/a.git#1"}
    put(tmp_path, {"node_modules/one": source})
    assert labels(read({"node_modules/one": source}, tmp_path)) == ["app-lib@1.0.0"]
    moved = source | {"resolved": "git+ssh://git@x.example/a.git#2"}
    with pytest.raises(ValueError, match="source repository"):
        read({"node_modules/one": moved}, tmp_path)


def test_folders_of_the_project_are_only_linked(tmp_path):
    link = {"resolved": "parts/one", "link": True}
    needs = {"parts/one/node_modules/helper": entry("helper", "2.0.0")}
    plan = read({"node_modules/one": link, "parts/one": {"version": "1.0.0"}, **needs})
    assert labels(plan) == ["app-lib@1.0.0", "helper@2.0.0"]
    outside = {"node_modules/one": {"resolved": "../one", "link": True}}
    with pytest.raises(ValueError, match=r"one would come from \.\./one, a folder"):
        read(outside, tmp_path)
    put(tmp_path, outside)
    assert labels(read(outside, tmp_path)) == ["app-lib@1.0.0"]
    with pytest.raises(ValueError, match=r"one would come from \.\./two, a folder"):
        read({"node_modules/one": {"resolved": "../two", "link": True}}, tmp_path)


def test_a_folder_that_takes_the_place_of_a_dependency_is_named():
    packages = {
        "node_modules/app-lib": entry("app-lib", dependencies={"one": "1", "@team/two": "1"}),
        "node_modules/one": {"resolved": "parts/one", "link": True},
        "parts/one": {"version": "1.0.0", "dependencies": {"three": "1"}},
        "node_modules/@team/two": entry("@team/two", dependencies={"four": "1"}),
        "node_modules/@team/two/node_modules/four": {"resolved": "parts/four", "link": True},
        # Nothing that is new needs this one.
        "node_modules/unrelated": {"resolved": "parts/unrelated", "link": True},
    }
    plan = read(packages)
    assert plan.install.own == ("four", "one")
    assert plan.install.kept == ()
    assert labels(plan) == ["app-lib@1.0.0", "@team/two@1.0.0"]


def test_a_link_to_a_package_with_an_entry_of_its_own():
    again = "node_modules/one/node_modules/two/node_modules/one"
    packages = {
        "node_modules/one": entry("one"),
        "node_modules/one/node_modules/two": entry("two"),
        again: {"resolved": "node_modules/one", "link": True},
    }
    plan = read(packages)
    assert labels(plan) == ["app-lib@1.0.0", "one@1.0.0", "two@1.0.0"]
    assert again not in plan.places
    assert plan.install.own == ()
    packages["node_modules/three"] = {"resolved": again, "link": True}
    with pytest.raises(ValueError, match="three would come from"):
        read(packages)


@pytest.mark.parametrize(
    "target", ["", "/x", "C:/x", "a/../../x", "node_modules/a", "a\\..\\..\\x", 1, None]
)
def test_other_links_are_refused(target):
    with pytest.raises(ValueError, match="a folder"):
        read({"node_modules/one": {"resolved": target, "link": True}})


@pytest.mark.parametrize("section", ["dependencies", "optionalDependencies", "peerDependencies"])
@pytest.mark.parametrize(
    "source",
    [
        "file:../../own",
        "FILE:own",
        " ../../own",
        "..",
        " ..",
        "a/../../../own",
        "a\\..\\own",
        "C:own",
        1,
    ],
)
def test_a_package_cannot_ask_for_a_folder(tmp_path, section, source):
    packages = {
        "node_modules/one": entry("one", **{section: {"two": source}}),
        "node_modules/two": {"resolved": "own", "link": True},
    }
    with pytest.raises(ValueError, match=r"one@1\.0\.0 needs two from .*, a folder"):
        read(packages, tmp_path)
    # The project had it before, and npm links to a folder that does not exist as well.
    put(tmp_path, packages)
    shutil.rmtree(tmp_path / "node_modules" / "two")
    assert labels(read(packages, tmp_path)) == ["app-lib@1.0.0"]
    packages["node_modules/two"] = {"resolved": "other", "link": True}
    with pytest.raises(ValueError, match="a folder"):
        read(packages, tmp_path)


def test_a_bundled_package_cannot_ask_for_a_folder():
    packages = {
        "node_modules/outer": entry("outer", bundleDependencies=["one"]),
        "node_modules/outer/node_modules/one": {
            "version": "1.0.0",
            "inBundle": True,
            "dependencies": {"two": "file:../../../../own"},
        },
        "node_modules/two": {"resolved": "own", "link": True},
    }
    with pytest.raises(ValueError, match=r"one@1\.0\.0 needs two from"):
        read(packages)


@pytest.mark.parametrize(
    "source", ["^1.0.0", "1 - 2 || >=3.0.0-rc.1+x", "latest", "", "npm:@a/b@1", "NPM:b@1"]
)
def test_a_package_can_use_a_workspace(source):
    packages = {
        "node_modules/one": entry("one", dependencies={"two": source}),
        "node_modules/two": {"resolved": "parts/two", "link": True},
        # The project can ask for its own folders in any way.
        "parts/two": {"version": "1.0.0", "dependencies": {"three": "file:../three"}},
        "node_modules/three": {"resolved": "parts/three", "link": True},
    }
    assert labels(read(packages)) == ["app-lib@1.0.0", "one@1.0.0"]


# What was asked for


@pytest.mark.parametrize(
    ("packages", "spec", "message"),
    [
        ({}, "other", "does not contain other"),
        ({}, "app-lib@2.0.0", r"is for app-lib@1\.0\.0"),
        ({"node_modules/other": entry("app-lib", name="app-lib")}, "other", "is for app-lib"),
        ({"node_modules/other": {"resolved": "x", "link": True}}, "other", "folder of this"),
        ({"node_modules/other": entry("other", **OTHER)}, "other", "not for this system"),
    ],
)
def test_the_plan_is_for_what_was_asked(packages, spec, message):
    with pytest.raises(ValueError, match=message):
        read(packages, spec=spec)


def test_build_metadata_does_not_count():
    assert read({}, spec="app-lib@1.0.0+build.5").install.requested.version == "1.0.0"


# Malformed


@pytest.mark.parametrize(
    "place",
    [
        "../node_modules/one",
        "/node_modules/one",
        "C:/node_modules/one",
        "a\\b/node_modules/one",
        "node_modules/../one",
        "node_modules/one/../../two",
        "node_modules/one/node_modules",
        "node_modules",
        "node_modules/",
        "node_modules/@team",
        "node_modules/one/two",
        "node_modules/one\\two",
        "node_modules/node_modules/one",
        "node_modules//one",
        "node_modules/.bin",
        "Node_Modules/one",
        "parts/NODE_MODULES/one",
        "node_modules/one/Node_Modules/two",
    ],
)
def test_strange_folders_are_refused(place):
    with pytest.raises(ValueError, match="malformed entry"):
        read({place: entry("one")})


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"version": None}, "no valid version"),
        ({"version": "1.0"}, "no valid version"),
        ({"version": ["1.0.0"]}, "no valid version"),
        ({"integrity": None}, "no hash"),
        ({"integrity": "sha512-"}, "no hash"),
        ({"integrity": 5}, "no hash"),
        ({"name": "a b"}, "without a valid name"),
        ({"name": None}, "without a valid name"),
    ],
)
def test_malformed_entries_are_refused(fields, message):
    with pytest.raises(ValueError, match=message):
        read({"node_modules/one": entry("one", **fields)})
    with pytest.raises(ValueError, match="malformed entry"):
        read({"node_modules/one": None})


def test_sizes_are_limited(monkeypatch):
    with pytest.raises(ValueError, match="too long"):
        read({"node_modules/a/" * 100 + "node_modules/a": entry("a")})
    monkeypatch.setattr(npm_plan, "_MAX_SIZE", 4)
    assert len(read({f"node_modules/{name}": entry(name) for name in "abc"}).places) == 4
    needs = {name: "1" for name in "abc"}
    with pytest.raises(ValueError, match="too many packages"):
        read({"node_modules/one": entry("one", dependencies=needs)})


def test_an_unusable_plan_is_an_install_error(tmp_path, monkeypatch):
    npm = Npm(Path("npm"), "11.0.0", "prefix", "cache", HERE)
    tree = ResolvedTree({}, b"{}", "package-lock.json", b"{}", {}, npm)
    monkeypatch.setattr(npm_plan, "resolve", lambda *_, **__: tree)
    with pytest.raises(InstallError, match="plan for app-lib@latest cannot be used") as failed:
        options = {"registry": REGISTRY, "environ": {}, "timeout_s": 1}
        plan_install(parse_spec("app-lib"), tmp_path, Path("npm"), **options)
    assert failed.value.kind == "tool"


names = st.sampled_from(("app-lib", "one", "@team/two", "node_modules", "..", ""))
places = st.lists(names, min_size=1, max_size=3).map(
    lambda found: "/".join(f"node_modules/{name}" for name in found)
)
values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=5) | names,
    lambda inner: st.lists(inner, max_size=2) | st.dictionaries(names, inner, max_size=2),
    max_leaves=4,
)
fields = st.sampled_from(
    ("version", "resolved", "integrity", "name", "link", "os", "cpu", "optional", "dependencies")
    + ("bundleDependencies", "inBundle", "optionalDependencies")
)


@given(st.dictionaries(places, st.tuples(names, st.dictionaries(fields, values, max_size=3))))
@settings(max_examples=300, deadline=None)
def test_every_folder_is_accounted_for_or_the_plan_is_refused(found):
    packages = {place: entry(name) | changes for place, (name, changes) in found.items()}
    try:
        plan = read(packages)
    except ValueError:
        return
    for place, given_entry in packages.items():
        if place in plan.places:
            package = plan.places[place]
            assert package in plan.install.packages
            assert package.url == given_entry["resolved"]
            assert package.url.startswith(f"{REGISTRY}/")
            assert package.integrity == given_entry["integrity"]
        else:
            assert (
                given_entry.get("link") is True
                or given_entry.get("optional") is True
                or not given_entry.get("resolved")
            )


# What npm really does with the plan


@pytest.fixture
def world(tmp_path, monkeypatch):
    if not HAS_NPM:
        pytest.skip("there is no npm")
    monkeypatch.setattr(npm_installer, "validate_registry_url", lambda url: url)
    with serving(LocalRegistry()) as registry:
        for version in ("1.0.0", "2.0.0"):
            registry.publish("helper", version)
        registry.publish("old", "1.0.0", dependencies={"helper": "1.0.0"})
        inner = {"node_modules/inside/package.json": b'{"name": "inside", "version": "1.0.0"}'}
        bundles = {"dependencies": {"inside": "1.0.0"}, "bundleDependencies": ["inside"]}
        registry.publish("outer", "1.0.0", inner, **bundles)
        for system in ("win32", "linux", "darwin"):
            registry.publish(f"native-{system}", "1.0.0", os=[system])
        registry.publish("app-lib", "1.0.0", dependencies={"helper": "1.0.0"})
        registry.publish(
            "app-lib",
            "2.0.0",
            dependencies={"helper": "2.0.0", "outer": "1.0.0", "al": "npm:helper@1.0.0"},
            optionalDependencies={f"native-{s}": "1.0.0" for s in ("win32", "linux", "darwin")},
        )
        yield registry, environment(tmp_path / "home")


def nothing(project, run):
    pass


def an_older_version(project, run):
    run("app-lib@1.0.0", "old@1.0.0")


def the_same_version(project, run):
    run("app-lib@2.0.0", "old@1.0.0")


def only_the_lockfile(project, run):
    the_same_version(project, run)
    shutil.rmtree(project / "node_modules")


def a_folder_is_gone(project, run):
    the_same_version(project, run)
    shutil.rmtree(project / "node_modules" / "helper")


def a_folder_is_a_link(project, run, place="node_modules/helper"):
    the_same_version(project, run)
    (project / place).rename(project.parent / "elsewhere")
    link_folder(project / place, project.parent / "elsewhere")


def all_folders_are_behind_a_link(project, run):
    a_folder_is_a_link(project, run, "node_modules")


def the_record_is_gone(project, run):
    the_same_version(project, run)
    (project / "node_modules" / ".package-lock.json").unlink()


@pytest.mark.parametrize(
    "prepare",
    [
        nothing,
        an_older_version,
        the_same_version,
        only_the_lockfile,
        a_folder_is_gone,
        a_folder_is_a_link,
        all_folders_are_behind_a_link,
        the_record_is_gone,
    ],
)
def test_npm_installs_what_is_planned(world, tmp_path, prepare):
    registry, environ = world
    project = write_project(tmp_path / "app", {"name": "app", "version": "1.0.0"})

    def run(*arguments):
        install(project, environ, registry.url, *arguments)

    prepare(project, run)
    before = files_below(project)
    plan = plan_install(
        parse_spec("app-lib@2.0.0"),
        project,
        find_npm(project, environ),
        registry=registry.url,
        environ=environ,
        timeout_s=60,
    )
    assert files_below(project) == before
    (project / "package.json").write_bytes(plan.tree.manifest)
    (project / plan.tree.lockfile_name).write_bytes(plan.tree.lockfile)
    changed = changed_by(project, run)

    inside = {place for place in changed if place.endswith("outer/node_modules/inside")}
    if prepare is the_record_is_gone:  # npm trusts the folders, but nothing says what is in them
        assert changed == set()
        assert len(plan.places) == 7
    else:
        assert changed - inside == set(plan.places)
    here = json.loads((project / "node_modules" / ".package-lock.json").read_text())["packages"]
    assert installed_folders(project) == set(here)
    for place, package in plan.places.items():
        assert (here[place]["resolved"], here[place]["integrity"]) == (
            package.url,
            package.integrity,
        )
    assert len(plan.install.elsewhere) == 2


@pytest.mark.parametrize("source", ["file:../../own", "a/../../../own", "file:../../own.tgz"])
def test_npm_plans_no_files_of_this_computer(world, tmp_path, source):
    registry, environ = world
    registry.publish("asks", "1.0.0", dependencies={"helper": source})
    project = write_project(tmp_path / "app", {"name": "app"})
    write_project(project / "own", {"name": "helper", "version": "1.0.0"})
    # An npm without a setting for it looks for the archive, but in the temporary folder.
    reason = r"from .*, a folder|from an? (folder|archive) on this|boomstack-.*own\.tgz"
    with pytest.raises(InstallError, match=reason):
        plan_install(
            parse_spec("asks"),
            project,
            find_npm(project, environ),
            registry=registry.url,
            environ=environ,
            timeout_s=60,
        )
