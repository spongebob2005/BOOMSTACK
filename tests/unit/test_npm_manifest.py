"""What npm's entry for a version and a package.json say, in the same terms."""

import json
import time

import pytest

from boomstack.acquisition.unpack import read_archive
from boomstack.ecosystems.npm.manifest import dependencies_of, published_form, read_manifests
from boomstack.ecosystems.npm.registry import Resolution
from boomstack.models import Dependency
from tests.fixtures.build_fixtures import Member, make_tgz


def both(config, file, entry, members=()):
    """The entry of the registry and the package.json, translated."""
    data = make_tgz([Member("package/package.json", json.dumps(file).encode()), *members])
    contents = read_archive(data, config.limits)
    resolution = Resolution("p", "1.0.0", "", None, None, manifest=entry)
    manifests = read_manifests(contents, resolution)
    (packaged,) = manifests.packaged
    return manifests.listed, packaged


def said(manifest):
    return (
        manifest.name,
        manifest.version,
        set(manifest.dependencies),
        dict(manifest.install_scripts),
        dict(manifest.commands),
    )


NATIVE = [Member("package/binding.gyp", b"{}")]

# As ``npm publish`` changes them (npm 11).
REWRITTEN = {
    "version": ({"version": "v1.0.0+build "}, {"version": "1.0.0"}),
    "a command": ({"bin": "./cli.js"}, {"bin": {"p": "cli.js"}}),
    "commands": ({"bin": {"a": "./bin/../a.js"}}, {"bin": {"a": "a.js"}}),
    "a list of commands": ({"bin": ["bin/a"]}, {"bin": {"a": "bin/a"}}),
    "a folder of commands": (
        {"directories": {"bin": "./bin"}},
        {"directories": {"bin": "./bin"}, "bin": {"a.js": "bin/a.js", "b": "bin/b"}},
    ),
    "a folder and no usable command": (
        {"directories": {"bin": "bin"}, "bin": {"a": 5, "": "b"}},
        {"directories": {"bin": "bin"}},
    ),
    "a local tool": (
        {"scripts": {"install": "./node_modules/.bin/tool x"}},
        {"scripts": {"install": "tool x"}},
    ),
    "other scripts": ({"scripts": {"test": "a", "install": ""}}, {"scripts": {"start": "b"}}),
    "optional dependencies": (
        {"optionalDependencies": {"a": "1"}},
        {"optionalDependencies": {"a": "1"}, "dependencies": {"a": "1"}},
    ),
    "a repository": (
        {"dependencies": {"a": "https://github.com/user/repo.git"}},
        {"dependencies": {"a": "git+https://github.com/user/repo.git"}},
    ),
    "a branch": (
        {"dependencies": {"a": "https://github.com/user/repo/tree/dev"}},
        {"dependencies": {"a": "git+https://github.com/user/repo.git#dev"}},
    ),
    "a list of dependencies": (
        {"dependencies": ["a@1.0", "b >=2"]},
        {"dependencies": {"a": "1.0", "b": ">=2"}},
    ),
    "what is no dependency": ({"dependencies": {"a": None}}, {"dependencies": {}}),
}


@pytest.mark.parametrize("name", REWRITTEN)
def test_what_npm_rewrites_on_publish_means_the_same(config, name):
    file, entry = ({"name": "p", "version": "1.0.0", **fields} for fields in REWRITTEN[name])
    listed, packaged = both(config, file, entry)
    assert said(listed) == said(packaged)


@pytest.mark.parametrize("gyp", ["binding.gyp", "other.gyp", "Binding.GYP"])
def test_npm_adds_the_script_that_builds_native_code(config, gyp):
    entry = {"scripts": {"install": "node-gyp rebuild"}, "gypfile": True}
    listed, packaged = both(config, {}, entry, [Member(f"package/{gyp}", b"{}")])
    assert dict(packaged.install_scripts) == {"install": "node-gyp rebuild"}
    assert dict(listed.install_scripts) == dict(packaged.install_scripts)


BUILDS = {"scripts": {"install": "node-gyp rebuild"}, "gypfile": True}


def test_npm_adds_that_script_also_if_the_build_is_then_left_out_of_the_package(config):
    listed, packaged = both(config, {"name": "p"}, {"name": "p", **BUILDS})
    assert dict(listed.install_scripts) == dict(packaged.install_scripts) == {}
    # The other scripts are compared as always.
    file, entry = {"scripts": {"postinstall": "x"}}, {"install": "node-gyp rebuild"}
    for other in ("x", "y"):
        scripts = {"scripts": {**entry, "postinstall": other}}
        listed, packaged = both(config, file, {**BUILDS, **scripts})
        assert dict(packaged.install_scripts) == {"postinstall": "x"}
        assert dict(listed.install_scripts) == {"postinstall": other}


@pytest.mark.parametrize(
    ("file", "entry", "names"),
    [
        ({}, {"gypfile": None}, []),
        ({}, {"scripts": {"install": "node-gyp rebuild && x"}}, []),
        ({}, {"scripts": {"install": "node-gyp rebuild", "preinstall": "x"}}, []),
        ({"scripts": {"preinstall": "x"}}, {}, []),
        ({"scripts": {"install": "x"}}, {}, []),
        # The package has a program of this name, which npm would start.
        ({"bin": {"node-gyp": "x.js"}}, {"bin": {"node-gyp": "x.js"}}, []),
        ({}, {"bin": {"node-gyp": "x.js"}}, []),
        ({}, {}, ["node_modules/.bin/node-gyp"]),
        ({}, {}, ["Node-Gyp.cmd"]),
        ({"directories": {"bin": "x"}}, {"directories": {"bin": "x"}}, ["x/node-gyp"]),
    ],
)
def test_a_script_that_npm_did_not_add_for_a_missing_build_stays(config, file, entry, names):
    members = [Member(f"package/{name}", b"") for name in names]
    listed, packaged = both(config, file, {**BUILDS, **entry}, members)
    assert "install" in listed.install_scripts
    assert dict(listed.install_scripts) != dict(packaged.install_scripts)


@pytest.mark.parametrize(
    "fields", [{"gypfile": False}, {"scripts": {"preinstall": "x"}}, {"scripts": {"install": "x"}}]
)
def test_npm_does_not_build_if_the_package_says_so(config, fields):
    listed, packaged = both(config, fields, {}, NATIVE)
    assert "node-gyp rebuild" not in packaged.install_scripts.values()
    assert dict(listed.install_scripts) == {"install": "node-gyp rebuild"}


@pytest.mark.parametrize(
    ("file", "entry"),
    [
        ({}, {"directories": {"bin": "x"}, "bin": {"npm": "x/npm"}}),
        ({}, {"directories": {"bin": "x"}}),  # Bun creates a command for each file in it
        ({"bin": "a.js"}, {"directories": {"bin": "x"}, "bin": {"p": "a.js", "npm": "x/npm"}}),
        # npm ignores the folder if there are commands.
        ({"bin": "a.js", "directories": {"bin": "x"}}, {"bin": {"p": "a.js", "npm": "x/npm"}}),
        (
            {"bin": "a.js", "directories": {"bin": "x"}},
            {"bin": {"p": "other.js"}, "directories": {"bin": "x"}},
        ),
        ({"directories": {"bin": "x"}}, {"bin": {"npm": "x/sub/other"}}),
        ({"directories": {"bin": "x"}}, {"bin": {"npm": "xy/npm"}}),
    ],
)
def test_a_folder_of_commands_does_not_hide_one_that_only_the_entry_names(config, file, entry):
    listed, packaged = both(config, {"name": "p", **file}, {"name": "p", **entry})
    assert dict(listed.commands) != dict(packaged.commands)


REPOSITORIES = [
    "user/repo",
    "github:user/repo",
    "git://github.com/user/repo.git",
    "git+ssh://git@github.com/user/repo.git",
    "git@github.com:user/repo.git",
    "https://token@www.GitHub.com/user/repo/",
]


@pytest.mark.parametrize("address", REPOSITORIES)
def test_a_repository_has_one_spelling(address):
    assert dependencies_of({"dependencies": {"a": address}}) == (
        Dependency("a", "github:user/repo"),
    )


@pytest.mark.parametrize(
    "address",
    [
        "https://github.com.example.com/user/repo",
        "https://example.com/github.com/user/repo",
        "https://github.com@example.com/user/repo",
        "https://github.com/user/repo/tarball/v1",
        "github.com/user/repo",
        "./user/repo",
        "gitlab:user/repo",
        "npm:user@^1",
        "~1.2",
    ],
)
def test_another_address_is_not_taken_for_a_repository_on_github(address):
    (found,) = dependencies_of({"dependencies": {"a": address}})
    assert not found.wanted.startswith("github:")


@pytest.mark.parametrize("wanted", ["npm:other@^1", "npm:@scope/other@1.0.0", "NPM:other@1"])
def test_the_name_of_an_alias_is_no_password(wanted):
    (found,) = dependencies_of({"dependencies": {"a": wanted}})
    assert found.wanted == wanted


def test_a_password_in_an_address_is_not_kept():
    (found,) = dependencies_of({"dependencies": {"a": "https://me:secret@example.com/a.tgz"}})
    assert found.wanted == "https://***@example.com/a.tgz"


@pytest.mark.parametrize("optional", [1, "true", "false", {}, [], None, False])
def test_only_true_makes_a_peer_optional(optional):
    # Bun installs the peer for each of these.
    document = {
        "peerDependencies": {"a": "1", "b": "1"},
        "peerDependenciesMeta": {"a": {"optional": optional}, "b": {"optional": True}},
    }
    assert dependencies_of(document) == (Dependency("a", "1", "peer"),)


def test_what_is_installed_with_a_package():
    document = {
        "dependencies": {"a": "1", "b": "1"},
        "optionalDependencies": {"b": "2"},
        "devDependencies": {"c": "1"},
        "peerDependencies": {"d": "1", "e": "1"},
        "peerDependenciesMeta": {"e": {"optional": True}},
    }
    assert dependencies_of(document) == (
        Dependency("a", "1"),
        Dependency("b", "2", "optional"),
        Dependency("d", "1", "peer"),
    )


@pytest.mark.parametrize("value", [None, 5, True, "", [], [None, 3, ""], {"a": {}}, {"a": [1]}])
def test_a_table_that_npm_would_drop_is_empty(value):
    names = ("dependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta")
    assert dependencies_of(dict.fromkeys(names, value)) == ()


def test_every_copy_that_lands_at_the_package_json_is_read(config):
    def document(version):
        return json.dumps({"name": "p", "version": version}).encode()

    data = make_tgz(
        [
            Member("package/package.json", document("1.0.0")),
            Member("package/PACKAGE.JSON", document("2.0.0")),  # the same file on Windows
            Member("other/package.json", document("3.0.0")),  # npm drops the first folder
            Member("package/lib/package.json", document("4.0.0")),
            Member("package/package.json", b"{"),
        ]
    )
    manifests = read_manifests(read_archive(data, config.limits), None)
    assert manifests.listed is None
    assert [(m.source, m.version) for m in manifests.packaged] == [
        ("package/package.json", "1.0.0"),
        ("package/PACKAGE.JSON", "2.0.0"),
        ("other/package.json", "3.0.0"),
    ]


def test_a_long_text_does_not_hold_up_the_scan():
    long = 200_000
    texts = [
        "a" * long + "/",
        "https://gitlab.com/" + "a/" * long + " ",
        "git@" + "g" * long + ":",
        "v=" * long + "+",
    ]
    started = time.perf_counter()
    for text in texts:
        dependencies_of({"dependencies": {"a": text}, "optionalDependencies": [text]})
        published_form(text)
    assert time.perf_counter() - started < 10  # a fraction of a second; hours if quadratic
