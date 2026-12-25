"""What counts was observed by starting Python 3.11, 3.12 and 3.15 with such files."""

import pytest

from boomstack.features.py_startup import read_pth, read_start


@pytest.mark.parametrize(
    ("raw", "lines"),
    [
        (b"import a", {"import a": 1}),
        (b"# x\nx\nimport\ta; b\r\nimport c\rimport d", {"import\ta; b": 3, "import c": 4}),
        (b"\xef\xbb\xbfimport a\n", {"import a": 1}),
        (b"  import a\n", {"import a": 1}),  # from Python 3.15 on
        (b"x\x0cimport a\n", {"import a": 1}),  # the same
        ("x\u2028import a\n".encode(), {"import a": 1}),
        (b"import a # \xe9\n", {"import a # \xe9": 1}),  # not UTF-8
    ],
)
def test_lines_of_code_are_found(raw, lines):
    assert lines.items() <= read_pth(raw).imports.items()


def test_a_line_is_read_whole_for_the_versions_that_do_not_split_it():
    found = read_pth(b"import a\x0c;import b\n").imports
    assert found == {"import a\x0c;import b": 1, "import a": 1}


@pytest.mark.parametrize("raw", [b"", b"\n\n", b"importlib\n", b"# import a\n", b"from a import b"])
def test_other_lines_are_not_code(raw):
    assert read_pth(raw).imports == {}


def test_other_lines_are_folders():
    raw = b"# comment\n\nlib\n  ..\\other  \nimport a\nimportlib\n"
    assert list(read_pth(raw).folders) == ["lib", "../other", "importlib"]


def test_the_functions_a_start_file_names():
    raw = b"\xef\xbb\xbf# x\n\n a.b:f \r\nc:g\na.b:f\n"
    assert read_start(raw) == {"a.b:f": 3, "c:g": 4}
