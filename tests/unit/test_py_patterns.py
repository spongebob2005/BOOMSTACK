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


def test_words_in_comments_and_strings_count_as_code():
    assert found("# import pty\n'import socket'") == {("pty", 0), ("socket", 1)}


def test_a_comment_does_not_break_a_statement_apart():
    # Read with the comment, ".system" belongs to "os.popen"; read without it, to "os".
    code = "x = (os\n # os.popen\n .system)"
    assert found(code) == {("os.system", 0), ("os.popen", 1), ("os.system", 1)}
