"""What Bun would put into node_modules is either scanned, or known to be there already."""

import json
import os
from pathlib import Path

import pytest

from boomstack.ecosystems.npm.spec import parse_spec
from boomstack.installers import bun as bun_installer
from boomstack.installers.bun_plan import plan_install
from boomstack.installers.gate import InstallError
from tests.fixtures.bun import (
    BUN,
    HASH,
    REGISTRY,
    environment,
    release,
    require_layout,
    run_bun,
    write_lock,
)
from tests.fixtures.bun_trees import plan_for
from tests.fixtures.npm_registry import LocalRegistry, link_folder, serving, write_project

needs_bun = pytest.mark.skipif(BUN is None, reason="there is no Bun")
LIB = release("app-lib", dependencies={"helper": "*"})


@pytest.fixture
def project(tmp_path):
    return write_project(tmp_path / "app", {"name": "app"})


def installed(project, place, name=None, version="1.0.0"):
    return write_project(
        project / place, {"name": name or place.rpartition("node_modules/")[2], "version": version}
    )


def refused(project, packages, spec="app-lib", **fields) -> str:
    with pytest.raises(ValueError) as caught:  # noqa: PT011 - the caller looks at the reason
        plan_for(project, packages, spec, **fields)
    return str(caught.value)


def labels(found):
    return {f"{package.name}@{package.version}" for package in found.install.packages}


def test_every_new_package_is_in_the_plan(project):
    other = "https://registry.example/helper/-/helper-2.0.0.tgz"
    found = plan_for(
        project,
        {
            "app-lib": LIB,
            "al": release("helper"),
            "helper": release("helper", "2.0.0", other),
            "@team/x": release("@team/x"),
            "app-lib/helper": release("helper"),
        },
        "app-lib@1.0.0",
    )
    places = {place: package.url for place, package in found.places.items()}
    assert places == {
        "node_modules/app-lib": f"{REGISTRY}/app-lib/-/app-lib-1.0.0.tgz",
        "node_modules/al": f"{REGISTRY}/helper/-/helper-1.0.0.tgz",
        "node_modules/helper": other,
        "node_modules/@team/x": f"{REGISTRY}/@team/x/-/x-1.0.0.tgz",
        "node_modules/app-lib/node_modules/helper": f"{REGISTRY}/helper/-/helper-1.0.0.tgz",
    }
    assert labels(found) == {"app-lib@1.0.0", "helper@1.0.0", "helper@2.0.0", "@team/x@1.0.0"}
    assert found.install.requested.name == "app-lib"
    assert found.install.requested.integrity == HASH
    assert (found.install.kept, found.install.installer) == ((), "bun 1.5.0")


def test_what_is_in_place_stays_and_what_is_replaced_is_named(project):
    installed(project, "node_modules/helper")
    installed(project, "node_modules/old", version="0.9.0")
    installed(project, "node_modules/other", "another")
    found = plan_for(
        project,
        {
            "app-lib": LIB,
            "helper": release("helper"),
            "old": release("old"),
            "other": release("other"),
        },
    )
    assert labels(found) == {"app-lib@1.0.0", "old@1.0.0", "other@1.0.0"}
    assert found.in_place == {"node_modules/helper"}
    assert found.install.kept == ("helper",)
    assert {p.name: versions for p, versions in found.replaced.items()} == {
        "old": ("0.9.0",),
        "other": ("1.0.0",),
    }


def test_what_lies_in_a_folder_that_is_replaced_is_not_in_place(project):
    inner = {"bundled": True}
    packages = {
        "app-lib": LIB,
        "old": release("old"),
        "stays": release("stays"),
        "own": ["own@file:parts/own", {}],
        "one": ["one@workspace:parts/one"],
        "old/in": release("in"),
        "old/packed": release("packed", **inner),
        "old/packed/deep": release("deep"),
        "old/in/deep": release("in"),
        "own/in": release("own-in"),
        "one/in": release("one-in"),
        "stays/in": release("stays-in"),
        "stays/packed": release("packed", **inner),
        "stays/packed/deep": release("stays-deep"),
    }
    for place, version in (("old", "0.9.0"), ("own", "1.0.0"), ("stays", "1.0.0")):
        installed(project, f"node_modules/{place}", version=version)
    for place, name in (
        ("node_modules/old/node_modules/in", "in"),
        ("node_modules/old/node_modules/in/node_modules/deep", "in"),
        ("node_modules/old/node_modules/packed/node_modules/deep", "deep"),
        ("node_modules/own/node_modules/in", "own-in"),
        ("parts/one/node_modules/in", "one-in"),
        ("node_modules/stays/node_modules/in", "stays-in"),
        ("node_modules/stays/node_modules/packed/node_modules/deep", "stays-deep"),
    ):
        installed(project, place, name)
    found = plan_for(project, packages)
    assert labels(found) == {f"{name}@1.0.0" for name in ("app-lib", "old", "in", "deep", "own-in")}
    assert found.in_place == {
        "node_modules/stays",
        "node_modules/stays/node_modules/in",
        "node_modules/stays/node_modules/packed/node_modules/deep",
        "parts/one/node_modules/in",
    }
    assert {package.name for package in found.replaced} == {"old"}


@pytest.mark.parametrize("content", ["", "[]", '{"name": "app-lib"}', '{"version": "1.0.0"}'])
def test_a_folder_without_a_name_and_version_does_not_count(project, content):
    installed(project, "node_modules/app-lib")
    assert plan_for(project, {"app-lib": LIB}).install.requested is None
    (project / "node_modules/app-lib/package.json").write_text(content)
    assert plan_for(project, {"app-lib": LIB}).install.requested is not None


def test_packages_for_other_systems_are_only_named(project):
    found = plan_for(
        project,
        {
            "app-lib": LIB,
            "win": release("win", os="win32"),
            "arm": release("arm", cpu=["arm64", "ia32"]),
            "none": release("none", os="none"),
            "not": release("not", os="!linux"),
            "here": release("here", os=["linux", "win32"], cpu="x64"),
            "musl": release("musl", libc="musl"),
        },
    )
    assert labels(found) == {"app-lib@1.0.0", "here@1.0.0", "musl@1.0.0"}
    assert found.install.elsewhere == ("arm@1.0.0", "none@1.0.0", "not@1.0.0", "win@1.0.0")
    reason = refused(project, {"app-lib": release("app-lib", os="win32")})
    assert reason == "app-lib is not for this system"


def test_only_what_is_below_a_package_can_be_bundled(project):
    bundled = {"bundled": True}
    found = plan_for(
        project,
        {
            "app-lib": LIB,
            "app-lib/inner": release("inner", **bundled),
            "top": release("top", **bundled),
            "one": ["one@workspace:parts/one"],
            "one/below": release("below", **bundled),
            "app-lib/said": release("said", bundled="yes"),
        },
    )
    assert labels(found) == {"app-lib@1.0.0", "top@1.0.0", "below@1.0.0", "said@1.0.0"}
    assert "parts/one/node_modules/below" in found.places


def test_folders_of_the_project_are_not_scanned(project):
    found = plan_for(
        project,
        {
            "app-lib": LIB,
            "one": ["one@workspace:parts/one"],
            "self": ["app@root:", {}],
            "part": ["part@file:./parts/x", {}],
            "app-lib/part": ["part@file:parts/x", {}],
        },
    )
    assert labels(found) == {"app-lib@1.0.0"}


@pytest.mark.parametrize("source", ["file:parts/x", "./parts/x", "a/../parts/x", "~/parts/x", 5])
@pytest.mark.parametrize("section", ["dependencies", "optionalDependencies", "peerDependencies"])
def test_a_package_cannot_ask_for_a_folder_of_the_project(project, source, section):
    asks = release("asks", **{section: {"part": source}})
    packages = {"app-lib": LIB, "part": ["part@file:parts/x", {}], "asks": asks}
    assert refused(project, packages) == f"asks@1.0.0 needs part from {source}, a folder"
    installed(project, "node_modules/asks")
    assert labels(plan_for(project, packages)) == {"app-lib@1.0.0"}


@pytest.mark.parametrize("source", ["^1.0.0", "latest", "npm:part@1.0.0"])
def test_a_workspace_can_be_the_version_that_a_package_needs(project, source):
    asks = release("asks", dependencies={"part": source})
    packages = {"app-lib": LIB, "part": ["part@workspace:parts/x"], "asks": asks}
    assert labels(plan_for(project, packages)) == {"app-lib@1.0.0", "asks@1.0.0"}


@pytest.mark.parametrize("source", ["workspace:parts/x", "file:parts/x"])
def test_a_folder_that_takes_the_place_of_a_dependency_is_named(project, source):
    folder = [f"helper@{source}"] if source.startswith("workspace") else [f"helper@{source}", {}]
    packages = {"app-lib": LIB, "helper": folder, "other": ["other@workspace:parts/other"]}
    found = plan_for(project, packages)
    assert found.install.own == ("helper",)
    assert labels(found) == {"app-lib@1.0.0"}
    packages["helper"] = release("helper")
    assert plan_for(project, packages).install.own == ()


@pytest.mark.parametrize(
    "value",
    [
        ["x@git+https://h.example/x.git#0123", {}, "0123", HASH],
        ["x@github:o/x#0123", {}, "o-x-0123", HASH],
        ["x@https://h.example/x.tgz", {}, HASH],
        [f"x@{REGISTRY}/x/-/x-1.0.0.tgz", {}, HASH],
        ["x@file:../x", {}],
        ["x@file:/x", {}],
        ["x@file:C:/x", {}],
        ["x@file:x.tgz", {}, HASH],
        ["x@./x.tgz", {}, HASH],
        ["x@link:x", {}],
    ],
)
def test_what_is_not_from_the_registry_is_refused_unless_it_is_there(project, value):
    packages = {"app-lib": LIB, "x": value}
    assert "x would come from x@" in refused(project, packages)
    installed(project, "node_modules/x")
    assert "x would come from x@" in refused(project, packages)
    before = {"bun.lock": write_lock({"x": value})}
    assert labels(plan_for(project, packages, before=before)) == {"app-lib@1.0.0"}
    changed = {"bun.lock": write_lock({"x": [value[0] + "4", *value[1:]]})}
    assert "x would come from x@" in refused(project, packages, before=changed)
    assert "x would come from x@" in refused(project, packages, before={"bun.lock": b"{"})


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        (["x@1.0.0", "https://other.example/x/-/x-1.0.0.tgz", {}, HASH], "would come from https"),
        (["x@1.0.0", f"{REGISTRY}.evil.example/x-1.0.0.tgz", {}, HASH], "would come from https"),
        (["x@1.0.0", f"{REGISTRY}/../x-1.0.0.tgz", {}, HASH], "not that of a package"),
        (["x@1.0.0", f"{REGISTRY}/x.zip", {}, HASH], "not that of a package"),
        (["x@1.0.0", "", {}, ""], "no hash"),
        (["x@1.0.0", "", {}, None], "no hash"),
        (["x@1.0.0", "", {}, "sha512-x"], "no hash"),
        (["x@1.0.0", None, {}, HASH], "does not say where"),
        (["x@1.0.0", "", {}], "malformed"),
        (["x@1.0.0"], "malformed"),
        (["x@1.0.0", "", {}, HASH, ""], "malformed"),
    ],
)
def test_a_package_needs_an_address_in_the_registry_and_a_hash(project, value, reason):
    assert reason in refused(project, {"app-lib": LIB, "x": value})


def test_the_answer_has_to_be_for_what_was_asked(project):
    assert "does not contain" in refused(project, {})
    assert "it is for other@1.0.0" in refused(project, {"app-lib": release("other")})
    assert "it is for app-lib@1.0.0" in refused(project, {"app-lib": LIB}, "app-lib@2.0.0")
    workspace = {"app-lib": ["app-lib@workspace:parts/one"]}
    assert "a folder of this project" in refused(project, workspace)
    assert plan_for(project, {"app-lib": LIB}, "app-lib@1.0.0+build").install.requested


# The isolated layout


def store(name, version="1.0.0"):
    return f"node_modules/.bun/{name.replace('/', '+')}@{version}/node_modules/{name}"


def test_the_isolated_layout_has_one_folder_for_each_package(project):
    packages = {
        "app-lib": release("app-lib", dependencies={"@team/x": "*", "peer": "*"}),
        "@team/x": release("@team/x"),
        "al": release("@team/x"),
        "peer": release("peer", peerDependencies={"@team/x": "*"}),
        "far": release("far", dependencies={"app-lib": "*"}),
    }
    workspaces = ("parts/one",)
    found = plan_for(project, packages, workspaces=workspaces)
    assert found.isolated
    assert set(found.places) == {store(n) for n in ("app-lib", "@team/x", "peer", "far")}

    for name in ("app-lib", "@team/x", "peer", "far"):
        installed(project, store(name), name)
    found = plan_for(project, packages, workspaces=workspaces)
    # The folders of the others can be there with another choice of the peer dependency.
    assert found.in_place == {store("@team/x")}
    assert labels(found) == {"app-lib@1.0.0", "peer@1.0.0", "far@1.0.0"}


def test_the_layout_that_is_there_is_kept(project):
    packages = {"app-lib": LIB}
    assert plan_for(project, packages).isolated is False
    assert plan_for(project, packages, workspaces=("p",)).isolated is True
    (project / "node_modules").mkdir()
    assert plan_for(project, packages, workspaces=("p",)).isolated is False
    (project / "node_modules/.bun").mkdir()
    assert plan_for(project, packages).isolated is True


def test_without_the_folder_of_the_project_nothing_is_in_place(project):
    """Older versions then install the packages of the workspaces again as well."""
    installed(project, "parts/one/node_modules/in", "one-in")
    packages = {
        "app-lib": LIB,
        "one": ["one@workspace:parts/one"],
        "one/in": release("one-in"),
    }
    assert labels(plan_for(project, packages)) == {"app-lib@1.0.0", "one-in@1.0.0"}
    (project / "node_modules").mkdir()
    assert labels(plan_for(project, packages)) == {"app-lib@1.0.0"}


def test_a_bun_without_the_isolated_layout_does_not_get_it(project):
    packages = {"app-lib": LIB}
    for version, isolated in (("1.2.18", False), ("1.2.19", True), ("1.3.0-canary.1+x", True)):
        found = plan_for(project, packages, workspaces=("p",), version=version)
        assert found.isolated is isolated
    (project / "node_modules/.bun").mkdir(parents=True)
    assert "which Bun 1.2.18 does not know" in refused(project, packages, version="1.2.18")


def test_only_what_the_project_needs_on_this_system_is_required(project):
    maybe = {"optionalDependencies": {"maybe": "*"}}
    packages = {
        "app-lib": release("app-lib", dependencies={"helper": "*", "maybe": "*"}, **maybe),
        "helper": release(
            "helper", peerDependencies={"peer": "*", "p2": "*"}, optionalPeers=["p2"]
        ),
        "maybe": release("maybe", dependencies={"deep": "*", "both": "*"}),
        "deep": release("deep"),
        "both": release("both"),
        "peer": release("peer", dependencies={"far": "*", "musl": "*"}),
        "p2": release("p2"),
        "far": release("far", os="win32", dependencies={"behind": "*"}),
        "behind": release("behind"),
        "musl": release("musl", libc="musl"),
        "dev": release("dev", dependencies={"both": "*"}),
        "one": ["one@workspace:parts/one"],
        "one/both": release("both", "2.0.0"),
    }
    needs = {"devDependencies": {"dev": "*"}, "optionalDependencies": {"app-lib": "*"}}
    folders = {"parts/one": {"name": "one", "dependencies": {"both": "*"}}}
    found = plan_for(project, packages, root=needs, workspaces=folders)
    names = {f"{package.name}@{package.version}" for package in found.optional}
    assert names == {f"{name}@1.0.0" for name in ("maybe", "deep", "p2", "musl", "behind")}
    assert found.optional < set(found.install.packages)
    # The one that was asked for is needed whatever is known about it.
    assert plan_for(project, {"app-lib": release("app-lib", libc="musl")}).optional == set()


# With a real Bun


@pytest.fixture
def world(project, tmp_path, monkeypatch):
    monkeypatch.setattr(bun_installer, "validate_registry_url", lambda url: url)
    homes = iter(range(100))
    project = project.resolve()

    def folders():
        found = {}
        for parent, inside, files in os.walk(project):
            here = Path(parent)
            # Not every Python tells the links that Bun makes on Windows from folders.
            inside[:] = [name for name in inside if (here / name).resolve() == here / name]
            if "package.json" in files and "node_modules" in here.parts:
                found[here.relative_to(project).as_posix()] = here.stat().st_ino
        return found

    def change(registry, *arguments):
        """Run Bun, and return the folders that it made."""
        before = folders()
        run_bun(project, tmp_path / f"home{next(homes)}", registry.url, *arguments)
        return {place for place, number in folders().items() if before.get(place) != number}

    def ask(registry, spec):
        return plan_install(
            parse_spec(spec),
            project,
            BUN,
            registry=registry.url,
            environ=environment(),
            timeout_s=60,
        )

    with serving(LocalRegistry()) as registry:
        for version in ("1.0.0", "2.0.0"):
            registry.publish("helper", version)
        registry.publish("other", "1.0.0", dependencies={"helper": "1.0.0"})
        registry.publish("never", "1.0.0", os=["none-such"])
        inner = {"node_modules/inner/package.json": b'{"name": "inner", "version": "1.0.0"}'}
        registry.publish("inner", "1.0.0")
        registry.publish(
            "app-lib",
            "1.0.0",
            inner,
            dependencies={"helper": "2.0.0", "al": "npm:helper@1.0.0", "inner": "1.0.0"},
            optionalDependencies={"never": "1.0.0"},
            bundleDependencies=["inner"],
        )
        yield registry, ask, change


@needs_bun
@pytest.mark.parametrize("layout", ["hoisted", "isolated"])
def test_the_plan_is_what_bun_installs(world, project, layout):
    require_layout(layout)
    registry, ask, change = world
    change(registry, "add", "other", f"--linker={layout}")
    found = ask(registry, "app-lib")
    assert found.isolated is (layout == "isolated")
    assert found.install.elsewhere == ("never@1.0.0",)
    (project / "package.json").write_bytes(found.tree.manifest)
    (project / "bun.lock").write_bytes(found.tree.lockfile)
    changed = change(registry, "install", f"--linker={layout}")
    bundled = {place for place in changed if place.endswith("/app-lib/node_modules/inner")}
    assert len(bundled) == 1
    assert changed - bundled == set(found.places)
    assert all(package.url.startswith(registry.url) for package in found.install.packages)


@needs_bun
def test_bun_keeps_a_folder_that_is_only_a_link(world, project, tmp_path):
    registry, ask, change = world
    change(registry, "add", "helper@1.0.0")
    place = project / "node_modules" / "helper"
    place.rename(tmp_path / "moved")
    link_folder(place, tmp_path / "moved")
    assert ask(registry, "other").in_place == {"node_modules/helper"}
    assert change(registry, "add", "other") == {"node_modules/other"}
    assert place.resolve() == (tmp_path / "moved").resolve()


@needs_bun
def test_an_archive_from_an_address_is_refused(world, project):
    registry, ask, _ = world
    address = f"{registry.url}/helper/-/helper-1.0.0.tgz"
    registry.publish("app-lib", "3.0.0", dependencies={"x": address})
    with pytest.raises(InstallError, match="would come from") as caught:
        ask(registry, "app-lib")
    assert caught.value.kind == "tool"
    assert json.loads((project / "package.json").read_text()) == {"name": "app"}
