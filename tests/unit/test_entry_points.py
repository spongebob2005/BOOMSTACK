"""Code that Node runs under a name that does not look like JavaScript.

Each accepted form was tried with Node itself, which runs the file when the package is loaded.
"""

import dataclasses

import pytest

from boomstack.acquisition.unpack import read_archive
from boomstack.features.npm_extract import extract
from boomstack.features.schema import KIND_SCRIPT_RUNS_UNREADABLE
from boomstack.policy.engine import load_policy
from boomstack.report import build_report
from boomstack.scan import run_scan
from tests.conftest import ExpiresAfter
from tests.fixtures.build_fixtures import Member, make_tgz, manifest

EXEC = b"require('child_process').exec('echo harmless');\n"


def package(files, **fields):
    members = [Member("package/package.json", manifest("p", **fields))]
    return make_tgz([*members, *(Member(f"package/{n}", data) for n, data in files.items())])


def extracted(config, files, limits=None, **fields):
    limits = limits or config.limits
    return extract(read_archive(package(files, **fields), limits), limits)


def analysed(extraction):
    return {o.path.removeprefix("package/") for o in extraction.observations}


@pytest.mark.parametrize(
    ("main", "file"),
    [
        ("x.txt", "x.txt"),
        ("payload", "payload"),
        ("x.png", "x.png"),
        ("x.css", "x.css"),
        ("x.JSON", "x.JSON"),
        (".json", ".json"),
        ("x.NODE", "x.NODE"),
        ("./x.txt/", "x.txt"),
        ("X.txt", "x.txt"),
        ("lib\\x.txt", "lib/x.txt"),
        ("../p/x.txt", "x.txt"),
        ("../../node_modules/p/x.txt", "x.txt"),
    ],
)
def test_the_main_file_is_analysed_under_any_name(config, main, file):
    extraction = extracted(config, {file: EXEC}, main=main)
    assert analysed(extraction) == {file}
    assert extraction.features.values["useProcess"].value


@pytest.mark.parametrize(
    "data", [b"MZ=1;" + EXEC, b"/*\xff\x00*/" + EXEC, b"#!/usr/bin/env node\r" + EXEC]
)
def test_first_bytes_and_odd_bytes_do_not_hide_the_main_file(config, data):
    assert analysed(extracted(config, {"payload": data}, main="payload")) == {"payload"}


@pytest.mark.parametrize(
    "fields",
    [
        {"bin": "c.txt"},
        {"bin": {"tool": "./c.txt"}},
        {"bin": {"tool": "../c.txt"}},
        {"directories": {"bin": "./"}, "bin": {"tool": "c.txt"}},
    ],
)
def test_commands_are_analysed_under_any_name(config, fields):
    assert analysed(extracted(config, {"c.txt": EXEC}, **fields)) == {"c.txt"}


def test_every_file_in_the_folder_of_commands_is_analysed(config):
    files = {"cmd/a.txt": EXEC, "cmd/b": EXEC, "other/c.txt": EXEC}
    extraction = extracted(config, files, directories={"bin": "./cmd"})
    assert analysed(extraction) == {"cmd/a.txt", "cmd/b"}


@pytest.mark.parametrize(
    "exports",
    [
        "./x.txt",
        ["./x.txt"],
        {".": "./x.txt"},
        {".": {"node": {"require": "./x.txt"}}},
        {"module-sync": "./x.txt"},
        {"./feature": "./x.txt"},
        {"./features/*": "./*.txt"},
        "./x%2etxt",
        "./x.txt?a#b",
        "./x\t.\r\ntxt",
        "./x.txt \x00\x1f",
        {"./*": "./*.txt?v=*"},
    ],
)
def test_exported_files_are_analysed_under_any_name(config, exports):
    assert analysed(extracted(config, {"x.txt": EXEC}, exports=exports)) == {"x.txt"}


@pytest.mark.parametrize(
    "exports",
    [{"types": "./x.txt"}, {"browser": "./x.txt"}, {"./*": "./*"}, "x.txt", 7, {".": None}],
)
def test_what_node_would_not_run_as_an_entry_is_left_alone(config, exports):
    assert analysed(extracted(config, {"x.txt": EXEC}, exports=exports)) == set()


def test_every_wildcard_of_a_target_is_filled_in(config):
    exports = {"./*": "./lib/*/*.txt"}
    assert analysed(extracted(config, {"lib/a/a.txt": EXEC}, exports=exports)) == {"lib/a/a.txt"}


def test_with_too_many_wildcards_every_file_counts(config):
    exports = {f"./{n}/*": f"./folder{n}/*" for n in range(101)}
    assert analysed(extracted(config, {"x.txt": EXEC}, exports=exports)) == {"x.txt"}
    del exports["./0/*"]
    assert analysed(extracted(config, {"x.txt": EXEC}, exports=exports)) == set()


@pytest.mark.parametrize(
    "specifier", ["./x.txt", "../p/x.txt", "p/x.txt", "#x", "./folder", "./x.txt/../x.txt"]
)
def test_files_that_analysed_code_loads_are_analysed_under_any_name(config, specifier):
    files = {
        "index.js": f"require('{specifier}');\n".encode(),
        "x.txt": EXEC,
        "folder/package.json": b'{"main": "../x.txt"}',
    }
    fields = {"imports": {"#x": "./x.txt"}} if specifier == "#x" else {}
    assert "x.txt" in analysed(extracted(config, files, **fields))


def test_a_chain_of_oddly_named_files_is_followed(config):
    files = {"a.txt": b"require('./b.dat');", "b.dat": b"require('./c');", "c": EXEC}
    assert "c" in analysed(extracted(config, files, main="a.txt"))


def test_entry_points_of_bundled_packages_are_analysed(config):
    files = {
        "node_modules/dep/package.json": manifest("dep", main="x.txt"),
        "node_modules/dep/x.txt": EXEC,
    }
    assert analysed(extracted(config, files)) == {"node_modules/dep/x.txt"}


def test_json_is_data_unless_it_is_not_json(config):
    index = b"require('./a.json'); require('./b.json');"
    files = {"index.js": index, "a.json": b'{"a": "eval(x)"}', "b.json": EXEC}
    extraction = extracted(config, files)
    assert analysed(extraction) == {"b.json"}
    assert extraction.files_analysed == 2


def test_large_json_is_not_a_gap_in_the_scan(config):
    limits = dataclasses.replace(config.limits, max_file_mb=1)
    data = b"[" + b"1," * 600_000 + b"1]"
    files = {"index.js": b"require('./data.json');", "data.json": data}
    scripts = {"postinstall": "node index.js"}
    extraction = extracted(config, files, limits, scripts=scripts)
    assert extraction.files_without_text == ()
    assert KIND_SCRIPT_RUNS_UNREADABLE not in {o.kind for o in extraction.observations}
    # Node runs a file with exactly this name as code.
    extraction = extracted(config, {".json": data}, limits, main=".json")
    assert extraction.files_without_text == ("package/.json",)


def test_a_stylesheet_that_a_bundler_loads_is_not_reported(config):
    files = {"index.js": b"require('./a.css');", "a.css": b".a { color: red; }\n"}
    extraction = extracted(config, files)
    assert extraction.parse_errors == ()
    assert extraction.files_without_text == ()


def test_files_that_nothing_runs_are_not_analysed(config):
    assert analysed(extracted(config, {"x.txt": EXEC})) == set()


@pytest.mark.parametrize("magic", [b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\x00asm"])
def test_a_compiled_command_is_not_a_gap_in_the_scan(config, magic):
    big = magic + b"\0" * (config.limits.max_file_mb * 1024 * 1024)
    for data in (magic, big):
        assert extracted(config, {"tool": data}, bin="tool").files_without_text == ()


def test_code_too_large_to_keep_makes_the_scan_incomplete(config, tmp_path):
    path = tmp_path / "p.tgz"
    big = EXEC + b"//" + b"x" * (config.limits.max_file_mb * 1024 * 1024)
    path.write_bytes(package({"x.txt": big}, main="x.txt"))
    policy = load_policy()
    run = run_scan(str(path), config, policy, "developer")
    result = run.evaluation
    assert build_report(run, config, policy)["risk"]["incomplete_reasons"] == [
        "a file that the package runs as code was too large to read"
    ]
    assert result.extraction.files_without_text == ("package/x.txt",)
    assert not result.assessment.complete
    assert (result.assessment.band, result.decision.action) == ("unknown", "warn")


def test_files_kept_undecoded_have_a_limit(config):
    limits = dataclasses.replace(config.limits, max_code_total_mb=1)
    files = {"a.dat": b"a" * 700_000, "b.dat": b"b" * 700_000}
    contents = read_archive(package(files), limits)
    assert contents.complete  # nothing runs them
    assert contents.get("package/a.dat").data == files["a.dat"]
    assert contents.get("package/b.dat").data is None
    assert extracted(config, files, limits, main="b.dat").files_without_text == ("package/b.dat",)


def test_a_hook_that_runs_an_odd_file_is_reported_and_analysed(config):
    files = {"load.js": b"require('./x.dat');", "x.dat": EXEC, "y.dat": EXEC}
    scripts = {"postinstall": "node load.js && node y.dat"}
    extraction = extracted(config, files, scripts=scripts)
    unreadable = [o for o in extraction.observations if o.kind == KIND_SCRIPT_RUNS_UNREADABLE]
    assert {o.detail for o in unreadable} == {"package/x.dat", "package/y.dat"}
    assert extraction.script_files == {f"package/{n}" for n in files}


def test_no_time_left_for_entry_points_is_noticed(config):
    contents = read_archive(package({"x.txt": EXEC}, exports="./x.txt"), config.limits)
    assert extract(contents, config.limits, ExpiresAfter(0)).unfinished
