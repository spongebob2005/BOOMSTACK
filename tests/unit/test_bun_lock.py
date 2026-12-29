"""bun.lock: what Bun writes is read, and everything else is refused."""

import json
import time

import pytest

from boomstack.installers import bun_lock
from boomstack.installers.bun_lock import parse_bun_lock, with_addresses
from tests.fixtures.bun import HASH, release, write_lock

# As Bun 1.5 writes it.
WRITTEN = """{
  "lockfileVersion": 2,
  "configVersion": 1,
  "workspaces": {
    "": {
      "name": "app",
      "dependencies": {
        "@team/lib": "1.0.0",
      },
    },
    "parts/one": {
      "name": "one",
    },
  },
  "packages": {
    "@team/lib": ["@team/lib@1.0.0", "", { "dependencies": { "al": "npm:helper@1.0.0" }, "os": [ "linux", "win32", ] }, "sha512-AA=="],

    "al": ["helper@1.0.0", "https://r.example/helper/-/helper-1.0.0.tgz", {}, "sha512-AA=="],

    "one": ["one@workspace:parts/one"],

    "self": ["app@root:", {}],

    "@team/lib/@x/y": ["@x/y@git+https://h.example/y.git#0123", {}, "0123", "sha512-AA=="],

    "one/al": ["al@2.0.0", "", {}, "sha512-AA=="],
  }
}
"""  # noqa: E501


def test_a_lockfile_as_bun_writes_it():
    lock = parse_bun_lock(WRITTEN.encode())
    packages = lock.packages
    lib = packages[("@team/lib",)]
    assert (lib.name, lib.source, lib.is_release) == ("@team/lib", "1.0.0", True)
    assert lib.details["os"] == ["linux", "win32"]
    assert packages[("al",)].name == "helper"
    assert packages[("one",)].workspace == "parts/one"
    assert packages[("self",)].workspace == ""
    other = packages[("@team/lib", "@x/y")]
    assert (other.is_release, other.workspace) == (False, None)
    assert other.label == "@x/y@git+https://h.example/y.git#0123"
    assert (lock.isolated, lock.patched) == (True, False)
    assert {lock.folder(key) for key in packages} == {
        "node_modules/@team/lib",
        "node_modules/al",
        "parts/one",
        "",
        "node_modules/@team/lib/node_modules/@x/y",
        "parts/one/node_modules/al",
    }


def test_a_dependency_is_the_nearest_one():
    needs = {"dependencies": {"b": "*"}, "peerDependencies": {"c": "*"}}
    lock = parse_bun_lock(
        write_lock(
            {
                "a": release("a", **needs, optionalDependencies={"gone": "*"}),
                "b": release("b", dependencies={"c": "*"}),
                "c": release("c"),
                "a/b": release("b", "2.0.0", dependencies={"c": "*"}),
                "a/b/c": release("c", "2.0.0"),
            }
        )
    )
    assert set(lock.needs(("a",))) == {("a", "b"), ("c",)}
    assert set(lock.needs(("a", "b"))) == {("a", "b", "c")}
    assert set(lock.needs(("b",))) == {("c",)}


def test_an_empty_address_can_be_filled_in():
    def address(name, version):
        return f"https://r.example/{name}/{version}"

    raw = write_lock(
        {
            "al": release("@team/x", "1.0.0", note=",]"),
            "b": release("b", url="https://r.example/b.tgz"),
            "one": ["one@workspace:parts/one"],
            "far": ["far@github:o/far#0123", {}, "0123", ""],
        }
    )
    before, after = parse_bun_lock(raw), parse_bun_lock(with_addresses(raw, address))
    alias, *others = after.packages
    assert after.packages[alias].values[0] == "https://r.example/@team/x/1.0.0"
    assert after.packages[alias].values[1:] == before.packages[alias].values[1:]
    assert all(after.packages[key] == before.packages[key] for key in others)
    # Nothing is written anew if there is nothing to fill in.
    complete = write_lock({"b": release("b", url="https://r.example/b.tgz")})
    assert with_addresses(complete, address) is complete


def test_only_extra_commas_are_left_out():
    raw = write_lock({"a": release("a", note=',] ,} \\", ]', bin={"x": ",}"})})
    assert parse_bun_lock(raw).packages[("a",)].details["note"] == ',] ,} \\", ]'


@pytest.mark.parametrize(
    ("version", "workspaces", "isolated"),
    [(1, ("parts/one",), True), (0, ("parts/one",), False), (None, ("p",), False), (1, (), False)],
)
def test_the_layout_that_bun_chooses(version, workspaces, isolated):
    lock = parse_bun_lock(write_lock({}, workspaces=workspaces, configVersion=version))
    assert lock.isolated is isolated


def test_a_lockfile_without_packages():
    raw = json.dumps({"workspaces": {"": {}}, "patchedDependencies": {"a@1.0.0": "a.patch"}})
    lock = parse_bun_lock(raw.encode())
    assert (lock.packages, lock.patched) == ({}, True)


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"{",
        b"\xff{}",
        b"[]",
        b"{}",
        b'{"workspaces": []}',
        b'{"workspaces": {}, "packages": []}',
        b'{"workspaces": {}, /* x */ "packages": {}}',
        b'{"workspaces": {}, "packages": ' + b"[" * 5000 + b"]" * 5000 + b"}",
    ],
)
def test_another_kind_of_file_is_refused(raw):
    with pytest.raises(ValueError, match="it "):
        parse_bun_lock(raw)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("a", None),
        ("a", []),
        ("a", {}),
        ("a", [1]),
        ("a", ["a"]),
        ("a", ["a@"]),
        ("a", ["../x@1.0.0", "", {}, HASH]),
        ("..", release("a")),
        ("a/../b", release("a")),
        ("a//b", release("a")),
        ("@team", release("a")),
        ("a/node_modules/b", release("b")),
        ("a/Node_Modules", release("b")),
        ("", release("a")),
        ("a/" * 600 + "a", release("a")),
        ("a", ["a@workspace:../out"]),
        ("a", ["a@workspace:C:/out"]),
        ("a", ["a@workspace:/out"]),
        ("a", ["a@workspace:parts\\one"]),
        ("a", ["a@workspace:node_modules/one"]),
    ],
)
def test_malformed_packages_are_refused(key, value):
    with pytest.raises(ValueError, match="it has a "):
        parse_bun_lock(write_lock({key: value}))


def test_the_size_is_limited(monkeypatch):
    monkeypatch.setattr(bun_lock, "_MAX_SIZE", 3)
    parse_bun_lock(write_lock({"a": release("a", dependencies={"b": "*"}), "b": release("b")}))
    with pytest.raises(ValueError, match="too many"):
        parse_bun_lock(write_lock({"a": release("a", dependencies={"b": "*", "c": "*", "d": "*"})}))


@pytest.mark.parametrize("text", ['"', '\\"', '"\\', ",", ", ", ",\n", '",', "[,", "\\"])
def test_reading_takes_linear_time(text):
    raw = (text * (1_000_000 // len(text))).encode()
    started = time.perf_counter()
    for content in (raw, b'"' + raw):
        with pytest.raises(ValueError, match="not valid"):
            parse_bun_lock(content)
    assert time.perf_counter() - started < 5
