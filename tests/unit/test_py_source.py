"""The text of a Python file is what Python itself reads. Its own compiler is the reference."""

import ast
import warnings

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

from boomstack.features.py_source import (
    _ASCII_COMPATIBLE,
    PythonSource,
    file_bytes,
    read_source,
)
from boomstack.models import ArchiveFile

HIDDEN_UTF7 = b"#+AAo-RAN = 1\n"


def tree(source):
    """What Python makes of the source, without running it, or None if it refuses it."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            return ast.dump(ast.parse(source))
        except (SyntaxError, ValueError, LookupError):
            return None


@pytest.mark.parametrize(
    "header",
    [
        b"# coding: utf-7\n",
        b"# -*- coding: UTF_7 -*-\n",
        b"# coding=u7\n",
        b"#!/usr/bin/python\n# coding: utf-7\n",
        b"\n# coding: utf-7\n",
        b"\x0c\n \t\x0c# xcoding:\t utf-7\n",
        b"#\r# coding: utf-7\r",
        b"# coding: ; coding: utf-7\n",
        b"#" + b"a" * 5000 + b" coding: utf-7\n",
    ],
)
def test_code_hidden_by_an_encoding_is_not_taken_for_a_comment(header):
    assert "RAN" in tree(header + HIDDEN_UTF7)
    assert read_source(header + HIDDEN_UTF7).unread_encoding


@pytest.mark.parametrize(
    "header",
    [
        b"",
        b"\n\n# coding: utf-7\n",
        b"x = 1\n# coding: utf-7\n",
        b"'''\n# coding: utf-7\n'''\n",
        b"\\\n# coding: utf-7\n",
        b"# coding : utf-7\n",
        b"# CODING: utf-7\n",
        b"# coding: utf-8 coding: utf-7\n",
        b"coding = 'utf-7'\n",
    ],
)
def test_a_declaration_that_python_ignores_is_ignored(header):
    assert "RAN" not in (tree(header + HIDDEN_UTF7) or "")
    assert read_source(header + HIDDEN_UTF7) == PythonSource((header + HIDDEN_UTF7).decode())


def test_lines_that_only_some_readers_separate_are_a_doubt():
    # The third line for an import, the first one for tokenize.open().
    assert read_source(b"#\r#\r# coding: utf-7\n" + HIDDEN_UTF7).unread_encoding == (
        "utf-7 or utf-8"
    )


@pytest.mark.parametrize("name", ["unicode_escape", "rot13", "utf-16", "mbcs", "pyxl", "utf.7"])
def test_any_other_encoding_is_named(name):
    source = read_source(f"# coding: {name}\nx = 1\n".encode())
    assert source == PythonSource(f"# coding: {name}\nx = 1\n", name)


@pytest.mark.parametrize("codec", sorted(_ASCII_COMPATIBLE))
def test_every_encoding_that_is_read_leaves_ascii_alone(codec):
    ascii_bytes = bytes(range(128))
    assert ascii_bytes.decode(codec) == ascii_bytes.decode("ascii")
    assert read_source(f"# coding: {codec}\n".encode()).unread_encoding == ""


@pytest.mark.parametrize(
    "name", ["UTF8", "utf_8", "utf-8-unix", "U8", "iso-latin-1-unix", "ISO_8859-1", "l1", "sjis"]
)
def test_other_spellings_of_an_encoding_are_known(name):
    raw = f"# coding: {name}\nx = 1\n".encode()
    assert tree(raw) is not None
    assert read_source(raw).unread_encoding == ""


def test_the_second_byte_of_a_character_is_not_a_backslash():
    raw = b"# coding: gbk\nx = '\x81\\'; y = 1\n"
    assert "y" in tree(raw)
    assert read_source(raw).text == "# coding: gbk\nx = '乗'; y = 1\n"


def test_line_ends_marks_and_zero_bytes():
    assert read_source(b"\xef\xbb\xbfa\r\nb\rc\0d\n").text == "a\nb\nc d\n"
    assert read_source(b"\xef\xbb\xbf# coding: utf-7\n").unread_encoding == ""  # refused by Python


@given(
    head=st.lists(
        st.sampled_from(
            [b"#", b"coding", b":", b"=", b" ", b"\t", b"\x0c", b"\n", b"\r", b"\r\n", b"x", b"-"]
            + [b"# coding: ", b"utf-8", b"latin-1", b"cp1252", b"gbk", b"utf-7", b"UTF8", b"-unix"]
            + [b"iso_8859_1", b"iso-latin-1-", b"u8", b"shift.jis", b"ascii", b"\xef\xbb\xbf"]
        ),
        max_size=8,
    ),
    body=st.lists(
        st.sampled_from(
            [b"x='", b"'", b"\\", b"\x81", b"\xe9", b"\n", b"\r", b"+AAo-", b"y", b"#"]
        ),
        max_size=6,
    ),
)
def test_source_that_is_read_is_what_python_compiles(head, body):
    raw = b"".join([*head, b"\n", *body, b"\n"])
    source = read_source(raw)
    # Python 3.11 ignores a backslash at the very end of a file, but not at the end of a string.
    assume(not source.text.endswith("\\\n"))
    compiled = tree(raw)
    if compiled is not None and not source.unread_encoding:
        # Older versions of Python accept bytes that are not UTF-8 in comments.
        assert tree(source.text) == compiled


def test_bytes_come_from_the_archive_as_they_were():
    assert file_bytes(ArchiveFile("a.py", 1, "file")) is None
    assert file_bytes(ArchiveFile("a.py", 2, "file", text="é")) == b"\xc3\xa9"
    assert file_bytes(ArchiveFile("a.py", 1, "file", text="\ufffd", data=b"\xe9")) == b"\xe9"
