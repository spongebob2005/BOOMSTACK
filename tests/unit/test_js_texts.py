"""What the functions of JavaScript make of texts. The expected values are those of Node."""

import itertools

import pytest

from boomstack.features.js_texts import METHODS, after_call, decoded, from_codes, unescaped


@pytest.mark.parametrize(
    ("text", "encoding", "expected"),
    [
        ("aHR0cHM=", "base64", "https"),
        ("aHR0cHM", "BASE64", "https"),
        (" aHR0\ncHM= ", "base64", "https"),
        ("fn5-", "base64url", "~~~"),
        ("fn5+", "base64url", "~~~"),
        ("6874747073", "hex", "https"),
        ("https", "utf8", "https"),
        ("https", "latin1", "https"),
        ("6874747", "hex", None),
        ("https", "ucs2", None),
        ("https", "unknown", None),
    ],
)
def test_decoded(text, encoding, expected):
    assert decoded(text, encoding) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [("%68%74tp", "http"), ("%u0068ttp", "http"), ("100%", "100%"), ("%C3%A4", "\u00e4")],
)
def test_unescaped(text, expected):
    assert unescaped(text) == expected


@pytest.mark.parametrize(
    ("codes", "expected"),
    [
        (["104", "0x69"], "hi"),
        ([], ""),
        (["104", None], None),
        (["x"], None),
        (["1e5"], None),
        (["0x110000"], None),
    ],
)
def test_from_codes(codes, expected):
    assert from_codes(codes) == expected


@pytest.mark.parametrize(
    ("text", "name", "given", "expected"),
    [
        ("a", "toString", [], "a"),
        ("abc", "toString", ["base64"], "YWJj"),
        ("abc", "toString", ["utf8"], "abc"),
        ("255", "toString", ["16"], None),
        (" a ", "trim", [], "a"),
        ("Ab", "toLowerCase", [], "ab"),
        ("Ab", "toUpperCase", [], "AB"),
        ("a", "concat", ["b", "c"], "abc"),
        ("a-b", "split", ["-"], ["a", "b"]),
        ("ab", "split", [""], ["a", "b"]),
        ("ab", "split", [], ["ab"]),
        ("a-b-c", "replace", ["-", ""], "ab-c"),
        ("a-b-c", "replaceAll", ["-", ""], "abc"),
        ("a-b", "replace", ["-", "$&"], None),
        ("a-b", "replace", [None, ""], None),
        ("abcd", "slice", ["1", "3"], "bc"),
        ("abcd", "slice", ["1"], "bcd"),
        ("abcd", "substring", [], "abcd"),
        ("abcd", "slice", ["x"], None),
        ("a" * 1_001, "split", [""], None),
        ("a" * 1_000, "replaceAll", ["a", "b" * 1_000], None),
        ("a" * 100_001, "trim", [], None),
    ],
)
def test_after_call(text, name, given, expected):
    assert after_call(text, name, given) == expected


@pytest.mark.parametrize("name", sorted(METHODS))
def test_any_arguments(name):
    """Code can give more or fewer arguments than a method has, and some are not known."""
    for given in itertools.product(["", "a", "1", "-1", None], repeat=3):
        for count in range(4):
            made = after_call("a1a", name, list(given[:count]))
            assert made is None or isinstance(made, str | list)
