import base64
import bz2
import gzip
import hashlib
import lzma
import marshal
import pickle
import textwrap
import time
import zlib

import pytest
from hypothesis import given
from hypothesis import strategies as st

from boomstack.features.encoded import (
    MIN_ENCODED_CHARS,
    binary_payload,
    encoded_payload,
    hides_text_in_escapes,
)

CODE = b"import os\nos.system('echo hello')\n" * 2


def base64_text(data):
    return base64.b64encode(data).decode()


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (base64_text(CODE), "base64, text"),
        (base64.urlsafe_b64encode(CODE).decode(), "base64, text"),
        (base64.urlsafe_b64encode(b"a = '>>>???'\n" * 5).decode(), "base64, text"),
        (base64_text(b"a=1\nb=2\n" * 8), "base64, text"),
        (base64_text(CODE).rstrip("="), "base64, text"),
        (base64_text(CODE)[::-1], "reversed base64, text"),
        (base64_text(zlib.compress(CODE)), "base64, zlib"),
        (base64_text(zlib.compress(CODE))[::-1], "reversed base64, zlib"),
        (base64_text(gzip.compress(CODE)), "base64, gzip"),
        (base64_text(bz2.compress(CODE)), "base64, bzip2"),
        (base64_text(lzma.compress(CODE)), "base64, xz"),
        (base64_text(marshal.dumps(compile(CODE, "", "exec"))), "base64, compiled Python"),
        (base64_text(pickle.dumps({"a": list(range(20))})), "base64, pickle"),
        (base64_text(b"MZ" + bytes(60)), "base64, program"),
        (CODE.hex(), "hex, text"),
        (CODE.hex(" "), "hex, text"),
        ("".join(f"\\x{byte:02x}" for byte in CODE), "hex, text"),
        (base64.b32encode(CODE).decode(), "base32, text"),
        (base64.b85encode(CODE).decode(), "base85, text"),
        (base64.a85encode(CODE).decode(), "ascii85, text"),
        # In the middle of something else, broken into lines, or without its first characters.
        (f"data = {base64_text(CODE)};", "base64, text"),
        ("\n  ".join(textwrap.wrap(base64_text(CODE * 5), 60)), "base64, text"),
        (base64_text(CODE)[1:], "base64, text"),
        ("gAAAAABpkjRA" + "A" * 80, "encrypted text"),
    ],
)
def test_a_payload_is_recognised_by_what_it_decodes_to(text, expected):
    assert encoded_payload(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "",
        "a_name_of_a_variable_that_is_rather_long",
        "https://files.example.org/packages/source/d/demo/demo-1.0.tar.gz",
        "The quick brown fox jumps over the lazy dog, again and again.",
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # a hash
        "3.14159265358979323846264338327950288419716939937510",
        "0." + "3" * 40,
        "314159265358979323846264338327950288419716939937510582",
        "-" * 80,
        "=" * 80,
        base64_text(b"\x89PNG\r\n\x1a\n" + bytes(range(200))),  # a picture
        base64_text(b"short text")[: MIN_ENCODED_CHARS - 1],
    ],
)
def test_ordinary_text_is_no_payload(text):
    assert encoded_payload(text) == ""


def test_a_line_of_wrapped_data_is_not_judged_by_itself():
    # A font holds its version as text, and one line of its base64 form can say just that.
    font = b"\x00\x01\x00\x00" + bytes(200) + b"Version 1.102; all rights reserved, 2024" * 3
    lines = textwrap.wrap(base64_text(font), 60)
    assert any(encoded_payload(line) for line in lines)
    assert encoded_payload("\n".join(lines)) == ""


def forms(key):
    texts = (base64_text(key), base64.urlsafe_b64encode(key).decode().rstrip("="), key.hex())
    return [found for text in texts for found in (encoded_payload(text), binary_payload(key))]


@given(st.integers(0, 2**32), st.sampled_from(["md5", "sha1", "sha256", "sha384", "sha512"]))
def test_keys_and_hashes_are_no_payload(seed, name):
    assert not any(forms(hashlib.new(name, str(seed).encode()).digest()))


@pytest.mark.parametrize(
    ("name", "number"),
    [
        ("sha1", 356),
        ("md5", 789),
        ("sha512", 21232),
        ("sha256", 31292),
        ("sha1", 39824),
        ("sha1", 46463),
        ("sha256", 82085),
        ("md5", 93026),
    ],
)
def test_hashes_that_start_like_packed_data_or_text(name, number):
    assert not any(forms(hashlib.new(name, str(number).encode()).digest()))


SHORT = b"import os;os.system('id')"


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (zlib.compress(SHORT), "zlib"),
        (zlib.compress(SHORT)[:-4], "zlib"),  # without its checksum, which Python can ignore
        (zlib.compress(SHORT) + b"more", "zlib"),
        (bz2.compress(SHORT), "bzip2"),
        (gzip.compress(SHORT), "gzip"),
        (pickle.dumps(["a", "b", "c", 1, 2, 3], protocol=2), "pickle"),
        (pickle.dumps(["a", "b", "c", 1, 2, 3], protocol=4) + b"more", "pickle"),
        (b"\x80\x02cos\n\xc3\xa9system\nU\x02id\x85R.", "pickle"),  # not in ASCII
        (SHORT[:18], "text"),
        (SHORT, "text"),
    ],
)
def test_little_packed_data_is_still_recognised(data, expected):
    if expected != "text":
        assert binary_payload(data) == expected
    texts = {"base64": base64_text(data), "hex": data.hex()}
    texts["base32"] = base64.b32encode(data).decode()
    if len(data) >= 32:
        texts |= {"base85": base64.b85encode(data).decode()}
        texts |= {"ascii85": base64.a85encode(data).decode()}
    for name, text in texts.items():
        if len(text) >= MIN_ENCODED_CHARS:
            assert encoded_payload(text) == f"{name}, {expected}"
            if name in ("base64", "base32"):
                assert encoded_payload(text.rstrip("=")) == f"{name}, {expected}"


def test_a_character_too_many_does_not_hide_packed_data():
    data = zlib.compress(SHORT + b"#")
    for name, text in (
        ("base64", base64.b64encode(data).decode().rstrip("=")),
        ("base32", base64.b32encode(data).decode().rstrip("=")),
    ):
        for end in range(1, 8):
            assert encoded_payload(text + "A" * end) == f"{name}, zlib"


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (zlib.compress(CODE), "zlib"),
        (pickle.dumps(["a"] * 20, protocol=4), "pickle"),
        (marshal.dumps(compile("a = 1", "", "exec")), "compiled Python"),
        (b"\x7fELF" + bytes(20), "program"),
        (b"PK\x03\x04" + bytes(20), "zip"),
        (b"x\x9c" + b"\xff" * 30, ""),  # the mark of zlib, and nothing that it accepts
        (b"MZ and other letters in a sentence", ""),
        (b"BZh5 and other letters in a sentence", ""),
        (pickle.dumps(list(range(100)), protocol=2)[:-5], "pickle"),
        (b"\x1f\x8b\x08", ""),  # too short to hold anything
        (b"", ""),
    ],
)
def test_packed_and_compiled_content_is_recognised(data, expected):
    assert binary_payload(data) == expected


@pytest.mark.parametrize(
    ("written", "expected"),
    [
        (r"\x73\x79\x73\x74\x65\x6d", True),
        (r"\163\171\163\164\145\155", True),
        (r"\u0073\u0079\u0073\u0074\u0065\u006d", True),
        (r"\U00000073\U00000079\U00000073\U00000074\U00000065\U0000006d", True),
        (r"\N{LATIN SMALL LETTER S}\N{LATIN SMALL LETTER Y}\N{NO SUCH LETTER}" * 3, True),
        (r"\x00\x01\xff\xfe\x80\x81\x82\x83\x84\x73\x75\x62\x70\x72\x6f\x63\x65\x73\x73", True),
        (r"\n\x73\n\x79\n\x73\n\x74\n\x65\n\x6d", True),
        (r"\xff" * 40 + r"\x61" * 5 + r"\x73\x75\x62\x70\x72\x6f\x63", True),
        (r"\xff" * 40 + r"\x73-\x75-\x62-\x70-\x72-\x6f-\x63-\x65-", False),
        (r"\xe9\xe8\xe0\xf9\xe2\xea\xee\xf4\xfb", False),  # letters that ASCII does not have
        (r"\x21\x23\x24\x61\x62\x63", False),
        ("system", False),
        (r"\x1b[31mred\x1b[0m", False),
        (r"\n\t\r\\", False),
        (r"\x00\x01\x02\x41\xff\xfe\x90\x42\x80", False),  # two letters by chance
        (r"\x00\x01\x02\x41\x90\x91\x62" * 4, False),
        (r"\x30\x31\x32\x33\x34\x35\x36\x37\x38\x39", False),  # digits have nothing to hide
        (r"\x4b\x4b\x4b\x57\x57\x57\x63\x63\x63\x6f\x6f\x6f", False),  # grey tones
        (r"\x20\x20\x20\x20\x20\x20\x20\x20", False),
    ],
)
def test_letters_written_as_escapes_are_noticed(written, expected):
    assert hides_text_in_escapes(written) is expected


@pytest.mark.parametrize(
    "text",
    ["=" * 10**6, "==a" * 300_000, "61 " * 300_000, "!a" * 500_000, "\\x61" * 250_000, "\\" * 10**6]
    + ["QUJD" * 250_000, ("QUJDREVG" * 9 + "\n") * 13_000, "a" * 23 + " " * 10**6],
)
def test_any_long_text_is_judged_in_linear_time(text):
    start = time.monotonic()
    encoded_payload(text)
    hides_text_in_escapes(text)
    assert time.monotonic() - start < 5


def test_little_of_a_compressed_payload_is_unpacked():
    bomb = zlib.compress(bytes(200_000_000), 9)
    start = time.monotonic()
    assert encoded_payload(base64_text(bomb)) == "base64, zlib"
    assert time.monotonic() - start < 1


@pytest.mark.parametrize(
    ("data", "is_pickle"),
    [
        (b"\x80\x04\x8c\x05posix\x8c\x20system-", True),
        (b"\x80\x02cposix\nsystem\nq\x00X\x10\x00\x00\x00i", True),
        (b"\x80\x04\x95\x1e\x01\x00\x00\x00\x00\x00\x00\x8c\xff\x00\x01\x02", True),
        (b"\x80\x04\x95\x1e\x01\x03\x09\x00\x00\x00\x00\x8c\xff\x00\x01\x02", False),
        (b"\x80\x04\x8c\x02\x01\x02\x8c\x20\x00\x01\x02\x03\x04\x05\x06\x07", False),
        (b"\x80\x04\x8c\xf0" + b"posix" * 4, False),
    ],
)
def test_the_start_of_a_pickle_counts_if_it_names_something(data, is_pickle):
    assert binary_payload(data) == ("pickle" if is_pickle else "")
