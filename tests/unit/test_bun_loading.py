"""Which files of a package Bun runs, in the ways that differ from Node.

Where a Bun is installed, it is the judge of the same cases: the files only print their names.
"""

import json
import subprocess

import pytest

from boomstack.acquisition.unpack import read_archive
from boomstack.deadline import NO_DEADLINE
from boomstack.features.npm_extract import extract, extract_for_bun
from boomstack.features.tsconfig import read_path_map
from tests.fixtures.build_fixtures import Member, make_tgz, manifest
from tests.fixtures.bun import BUN, environment

needs_bun = pytest.mark.skipif(BUN is None, reason="there is no Bun")

TYPES = {"compilerOptions": {"paths": {"left-pad": ["./x.dat"], "#t/*": ["./lib/*"]}}}
JSX = "module.exports = { jsxDEV() {}, jsx() {}, jsxs() {}, Fragment: 1 };"
# What i.js loads, the fields of package.json, other files, and the file that runs.
CASES = [
    ("./x", {}, {}, "x.ts"),
    ("./x", {}, {}, "x.tsx"),
    ("./x", {}, {}, "x.mts"),
    ("./x", {}, {}, "x.cts"),
    ("./x", {}, {}, "x.jsx"),
    ("./x.js", {}, {}, "x.ts"),
    ("./x.js", {}, {}, "x.tsx"),
    ("./x.jsx", {}, {}, "x.tsx"),
    ("./x.js", {}, {}, "x.js.ts"),
    ("./x.json", {}, {}, "x.json.ts"),
    ("./x.d.ts", {}, {}, "x.d.ts"),
    ("./x.d", {}, {}, "x.d.ts"),
    ("./x.txt.js", {}, {}, "x.txt.ts"),
    ("./x.js?v=1", {}, {}, "x.ts"),
    ("./lib", {}, {}, "lib/index.ts"),
    ("./lib/", {}, {}, "lib"),
    ("./lib", {}, {"lib/package.json": '{"main": "x.js"}'}, "lib/x.ts"),
    ("./lib", {}, {"lib/package.json": '{"main": "no", "module": "x"}'}, "lib/x.ts"),
    (".", {"main": "gone.js", "module": "x.js"}, {}, "x.js"),
    ("p/x.js", {}, {}, "x.ts"),
    ("p?v=1", {"main": "x.ts"}, {}, "x.ts"),
    ("p/sub", {"exports": {"./sub": {"bun": "./x.ts", "default": "./n.js"}}}, {}, "x.ts"),
    ("p/sub", {"exports": {"./sub": "./x.js"}}, {}, "x.ts"),
    ("#x", {"imports": {"#x": "./lib/x.js"}}, {}, "lib/x.ts"),
    ("left-pad", {}, {"tsconfig.json": json.dumps(TYPES)}, "x.dat"),
    ("left-pad", {}, {"jsconfig.json": json.dumps(TYPES)}, "x.dat"),
    ("#t/x", {}, {"tsconfig.json": json.dumps(TYPES)}, "lib/x.ts"),
    (
        "left-pad",
        {},
        {"tsconfig.json": '{"compilerOptions": {"baseUrl": "lib"}}'},
        "lib/left-pad.ts",
    ),
    ("left-pad", {}, {"tsconfig.json": "// a\n" + json.dumps(TYPES).replace("]", ",]")}, "x.dat"),
    ("dep/x", {}, {"node_modules/dep/package.json": "{}"}, "node_modules/dep/x.ts"),
]


def run_by_us(config, files, extractor=extract_for_bun, hook="node i.js", **fields):
    package_json = manifest("p", scripts={"postinstall": hook}, **fields)
    members = [Member("package/package.json", package_json)]
    members += [Member(f"package/{name}", text.encode()) for name, text in files.items()]
    return extractor(read_archive(make_tgz(members), config.limits), config.limits, NO_DEADLINE)


def names(extraction):
    return {path.removeprefix("package/") for path in extraction.script_files}


def says(name):
    return f"console.log('ran {name}');"


@pytest.mark.parametrize(("specifier", "fields", "files", "runs"), CASES)
def test_a_specifier_leads_to_the_file_that_bun_runs(config, specifier, fields, files, runs):
    files = {"i.js": f"require('{specifier}')", runs: says(runs)} | files
    extraction = run_by_us(config, files, **fields)
    assert names(extraction) == {"i.js", runs}
    assert extraction.is_complete


@needs_bun
@pytest.mark.parametrize(("specifier", "fields", "files", "runs"), CASES)
def test_bun_runs_that_file(tmp_path, specifier, fields, files, runs):
    home = tmp_path / "node_modules" / "p"
    package_json = manifest("p", **fields).decode()
    files = {
        "i.js": f"require('{specifier}')",
        runs: says(runs),
        "package.json": package_json,
    } | files
    for name, text in files.items():
        (home / name).parent.mkdir(parents=True, exist_ok=True)
        (home / name).write_text(text, encoding="utf-8")
    done = subprocess.run(  # noqa: S603
        [BUN, "i.js"], cwd=home, env=environment(), capture_output=True, text=True, timeout=60
    )
    assert done.stdout.strip() == f"ran {runs}", done.stderr


def test_jsx_runs_the_module_that_a_comment_names(config):
    files = {"i.jsx": "// @jsxImportSource ./lib\nconst a = <b/>;", "lib/jsx-dev-runtime": JSX}
    extraction = run_by_us(config, files, hook="node i.jsx")
    assert names(extraction) == {"i.jsx", "lib/jsx-dev-runtime"}


def test_all_typescript_is_analysed_and_declarations_are_not(config):
    code = {"a.ts": "eval(x)", "b.TSX": "eval(x)", "c.mts": "eval(x)", "d.cts": "eval(x)"}
    types = {"a.d.ts": "eval(x)", "b.d.mts": "eval(x)", "c.d.cts": "eval(x)", "s.css": "a{}"}
    package = code | {"e.jsx": "eval(x)"} | types
    extraction = run_by_us(config, package, hook="echo")
    assert {o.path for o in extraction.observations if o.kind == "js.eval"} == {
        f"package/{name}" for name in (*code, "e.jsx")
    }
    assert extraction.files_analysed == 5
    assert run_by_us(config, package, extract, hook="echo").files_analysed == 0


def test_the_module_field_names_an_entry_point(config):
    extraction = run_by_us(config, {"x.dat": "eval(x)"}, hook="echo", module="x.dat")
    assert [o.path for o in extraction.observations if o.kind == "js.eval"] == ["package/x.dat"]


def test_a_large_file_gets_a_pattern_search_as_in_javascript(config):
    large = "eval(x);\n" + ("//" + " padding" * 20 + "\n") * 14_000
    files = {"a.ts": large, "b.dat": large}
    extraction = run_by_us(config, files, hook="echo")
    assert extraction.regex_only == ("package/a.ts",)
    assert extraction.is_complete


@pytest.mark.parametrize("hook", ["node i.mjs", "echo"])
def test_a_large_file_of_data_that_runs_as_code_is_not_passed_over(config, hook):
    large = "//" + " " * (config.limits.max_file_mb << 20) + "\neval(x)"
    files = {"i.mjs": "import './x.json' with { type: 'ts' };", "x.json": large}
    extraction = run_by_us(config, files, hook=hook)
    assert extraction.files_without_text == ("package/x.json",)
    assert not extraction.is_complete
    unreadable = {o.detail for o in extraction.observations if o.kind == "script.runs_unreadable"}
    assert unreadable == ({"package/x.json"} if hook != "echo" else set())
    # Node cannot run it, and as data it does nothing.
    assert run_by_us(config, files, extract, hook=hook).is_complete
    files["i.mjs"] = "import './x.json' with { type: 'json' };"
    assert run_by_us(config, files, hook=hook).is_complete


def test_settings_that_cannot_be_read_can_mean_any_file(config):
    settings = '{"compilerOptions": {"paths": {"a": ["./x.dat"]}, "paths": {}}}'
    for text in (settings, '{"paths": '):
        files = {"i.js": "require('left-pad')", "x.dat": says("x"), "tsconfig.json": text}
        assert "x.dat" in names(run_by_us(config, files))


@pytest.mark.parametrize("text", ["", "[]", "{", '{"compilerOptions": 1}', '{"files": []}'])
def test_settings_without_paths_lead_nowhere(text):
    assert read_path_map("package", text).table == {}


@pytest.mark.parametrize("unit", ['"', "/*", ",", ", ", '"\\', "//", "{,"])
def test_long_settings_take_linear_time(unit):
    read_path_map("package", unit * (1_000_000 // len(unit)))
