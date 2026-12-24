import pytest

from boomstack.deadline import NO_DEADLINE
from boomstack.features.py_flow import NameFlow
from boomstack.features.py_patterns import find_names


def found(code):
    names = NameFlow()
    find_names(code, names, NO_DEADLINE)
    return {(name, row) for name, row, _ in names.sightings(NO_DEADLINE)}


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("import os, subprocess as s\n", {("subprocess", 0)}),
        ("\nfrom os import (path as p,\n  system)\n", {("os.system", 1)}),
        ("from . import x\nfrom .a.b import Popen\n", {("subprocess", 1)}),
        ("import os as o\n\no \\\n . system('x')", {("os.system", 2)}),
        ("a = b = os\na.system('x')", {("os.system", 1)}),
        ("f().check_output(x)", {("subprocess", 0)}),
        ("importos.system import_os important.x", set()),
    ],
)
def test_names_are_found_with_their_line(code, expected):
    assert found(code) == expected


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("import os.path\nos.system('x')", {("os.system", 1)}),
        ("import os\nx = os.system", {("os.system", 1)}),
        ("from .requests import get", set()),
        ("from requests import get", {("requests", 0)}),
        ("import os\nv = vars(os)\nv['system']", {("os.__dict__", 1), ("os.system", 2)}),
        ("import os\nobject.__getattribute__(os, 'system')", {("os.system", 1)}),
        ("import os\nos.__getattribute__(n)", {("builtins.getattr", 1)}),
        ("import os\ngetattr(os, n)", {("builtins.getattr", 1)}),
        ("import a\ngetattr(a, n)", set()),
        ("import operator, sys\noperator.getitem(sys.modules, 'subprocess')", {("subprocess", 1)}),
        ("import importlib\nimportlib.import_module('requests')", {("requests", 1)}),
        ("from pkgutil import resolve_name\nresolve_name('os:system')", {("os.system", 1)}),
        ("m = f(n)\nm.system('x')", set()),
        ("get('popen')", set()),
    ],
)
def test_lookups_through_a_plain_string_are_followed(code, expected):
    assert found(code) == expected


@pytest.mark.parametrize(
    "code",
    [
        "m = __import__(n)\nm.system('x')",
        "import a\nm = getattr(a, 'b')\nm.system('x')",
        "import a\ng = getattr(a, 'os')\ng.system('x')",
        # Which function is called is only known after the last line.
        "import os\ng = b.getattr\ng(os, 'system')\nb = __import__('builtins')",
        "m = i(n)\nm.system('x')\ni = __import__",
    ],
)
def test_what_a_lookup_gives_is_followed(code):
    assert "os.system" in {name for name, _ in found(code)}


def test_words_in_comments_and_strings_count_as_code():
    assert found("# import pty\n'import socket'") == {("pty", 0), ("socket", 1)}


def test_a_comment_does_not_break_a_statement_apart():
    # Read with the comment, ".system" belongs to "os.popen"; read without it, to "os".
    code = "x = (os\n # os.popen\n .system)"
    assert found(code) == {("os.system", 0), ("os.popen", 1), ("os.system", 1)}
