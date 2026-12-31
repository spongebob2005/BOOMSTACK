"""Commands are taken out of gyp files as text, and what is no plain value is reported."""

import time
from dataclasses import replace

import pytest

from boomstack.acquisition.unpack import read_archive
from boomstack.config import load_config
from boomstack.deadline import NO_DEADLINE, Deadline, OutOfTime
from boomstack.features.gyp import GypCommand, NotRead, gyp_commands
from boomstack.features.npm_extract import extract
from boomstack.features.package_files import Copy, PackageFiles
from boomstack.features.schema import KIND_SCRIPT_RUNS_JS
from tests.fixtures.build_fixtures import Member, make_tgz


def read(files, deadline=NO_DEADLINE):
    files = files if isinstance(files, dict) else {"binding.gyp": files}
    copies = {f"package/{n}": [Copy(f"package/{n}", text)] for n, text in files.items()}
    return list(gyp_commands(PackageFiles("package", copies), "package", deadline))


def commands(files):
    return [found.text for found in read(files) if isinstance(found, GypCommand)]


def not_read(files):
    return [found.why for found in read(files) if isinstance(found, NotRead)]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("{'a': '<!(x y)'}", ["x y"]),
        ("{'a': 'before <!@(x) and <!(y) after'}", ["x", "y"]),
        ("{'a': '<!(x \"(\" y)'}", ['x "(" y)']),  # gyp counts the parentheses, too
        ("{'a': '<!pymod_do_main(m x)'}", ["python -m m x"]),
        ("{'action': ['x', 'a b', '<(c)'], 'c': 'd e'}", ["x 'a b' d e"]),
        ("{'action': 'x y'}", ["x y"]),
        ("{'a': '<(b)', 'b': '<!(x)'}", ["x"]),
        ("{'a%': ['x', 'y'], 'b': '<!(<@(a))'}", ["x y"]),
        ("{'a': '-I<(b)', 'b': 'include'}", []),
        ("{'cflags': ['-O2', '-DA=\"b\"']}", []),
        ("{'sources/': [['exclude', 'a|b'], ['include', 'c|d']]}", []),
    ],
)
def test_commands_as_gyp_runs_them(text, expected):
    assert list(dict.fromkeys(commands(text))) == expected
    assert not_read(text) == []


def test_every_value_of_a_variable_is_tried():
    text = (
        "{'conditions': [['OS==\"win\"', {'v': {'c': 'x'}}, {'v': {'c': 'y'}}]], 'a': '<!(<(c))'}"
    )
    assert commands(text) == ["x", "y"]


def test_the_place_of_a_command():
    (found,) = read({"binding.gyp": "{'includes': ['b/c.gypi']}", "b/c.gypi": "{\n'a': '<!(x)'}"})
    assert (found.path, found.line, found.folder) == ("package/b/c.gypi", 2, "package/b")
    assert found.excerpt == "'a': '<!(x)'}"


def test_files_that_name_each_other_are_read_once():
    files = {"binding.gyp": "{'includes': ['a.gypi'], 'x': '<!(x)'}"}
    files["a.gypi"] = "{'includes': ['binding.gyp', 'a.gypi'], 'y': '<!(y)'}"
    assert sorted(commands(files)) == ["x", "y"]


def test_a_file_whose_folder_is_a_variable():
    files = {"binding.gyp": "{'includes': ['<(x)/a.gypi']}", "b/a.gypi": "{'c': '<!(y)'}"}
    assert commands(files) == ["y"]


def test_what_is_written_into_a_file():
    assert "node e.js" in commands("{'a': '<|(x.sh node e.js)'}")


def test_other_files_cannot_push_it_out_of_what_is_read():
    limits = replace(load_config().limits, max_code_total_mb=1)
    document = b'{"name": "p", "version": "1.0.0"}'
    members = [Member("package/package.json", document)]
    members += [Member("package/a.dat", b"\0" * 1_048_000 + b"a" * 500)]
    members += [Member("package/binding.gyp", b"{'a': '<!(node e.js)'}" + b" " * 1000)]
    found = read_archive(make_tgz([*members, Member("package/e.js", b"1;")]), limits)
    observations = extract(found, limits).observations
    assert "package/e.js" in {o.path for o in observations if o.kind == KIND_SCRIPT_RUNS_JS}


def test_files_of_a_dependency_that_a_command_names():
    files = {"binding.gyp": "{'dependencies': ['<!(node -p \"x\")']}"}
    files["node_modules/api/node_api.gyp"] = "{'a': '<!(y)'}"
    assert commands(files) == ['node -p "x"', "y"]


@pytest.mark.parametrize(
    "text",
    [
        "{'a': __import__('x')}",
        "{'a': f'{x}'}",
        "{'a': [x for x in y]}",
        "{'a': b.c}",
        "{'conditions': [['x.__class__ == 1', {}]]}",
        "(lambda: {})()",
    ],
)
def test_an_expression_that_python_works_out_is_reported(text):
    assert not_read(text)


def test_a_condition_that_only_compares_texts_is_not():
    assert (
        not_read("{'conditions': [['target_arch.endswith(\"64\") and OS==\"linux\"', {}]]}") == []
    )


def test_a_file_with_errors_is_reported_and_read():
    text = "{'a': '<!(x)', ]"
    assert commands(text) == ["x"]
    assert not_read(text) == ["has errors"]


def test_a_file_that_was_not_read_is_reported():
    assert not_read({"binding.gyp": None}) == ["package/binding.gyp"]


def test_without_a_gyp_file_there_is_nothing():
    assert read({"other.gyp": "{'a': '<!(x)'}"}) == []


def test_the_deadline_is_kept():
    with pytest.raises(OutOfTime):
        read("{'a': '<!(x)'}", Deadline(0))


@pytest.mark.parametrize(
    "text",
    [
        "{'a': '" + "<!(" * 30_000 + "'}",
        "{'a': '" + "<(b" * 30_000 + "'}",
        "{'a': '<!(<(a))'}",
        "{"
        + "".join(f"'v{n}': '<(v{n + 1})<(v{n + 1})'," for n in range(60))
        + "'x': '<!(<(v0))'}",
        "{'a': [" + ",".join(f"'x{n}'" for n in range(5_000)) + "], 'b': '<!(<(a))'}",
        "{'v': {'c': 'x'}," * 2_000 + "'a': '<!(<(c))'" + "}" * 2_000,
        "{'a': " + "[" * 3_000 + "]" * 3_000 + "}",
        "{'a': '" + "$(shell " * 10_000 + "'}",
    ],
)
def test_hostile_files_are_read_in_a_moment(text):
    start = time.perf_counter()
    found = read(text)
    assert len(found) < 5_000
    assert time.perf_counter() - start < 5


def test_more_values_than_are_tried_are_reported():
    values = ",".join(f"{{'c': 'x{n}'}}" for n in range(150))
    text = f"{{'conditions': [['OS==1', {{'l': [{values}]}}]], 'a': '<!(<(c))'}}"
    assert "more variables than are followed" in not_read(text)
