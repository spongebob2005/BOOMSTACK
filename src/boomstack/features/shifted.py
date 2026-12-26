"""Find code of which every character was changed in the same way.

``"".join(chr(n - 7) for n in DATA)`` has endless spellings, but whichever way it is written, the
difference between two neighbours in ``DATA`` stays what it was in the code. The words that code is
made of are looked for by these differences, so neither the key nor the way back has to be known.
Nothing is decoded with what the package says, and nothing is run.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from typing import NamedTuple

from ..deadline import Deadline

# What programs that are worth hiding are made of. Two of them with the same key are no accident.
_WORDS = (
    *(b"import", b"system", b"subprocess", b"Popen(", b"socket", b"connect", b"urlopen"),
    *(b"requests", b"http://", b"https://", b"urllib", b"exec(", b"eval(", b"compile("),
    *(b"base64", b"decode(", b"decompress", b"marshal", b"getattr(", b"environ", b"open("),
    *(b"curl ", b"wget ", b"powershell", b"cmd.exe", b"/bin/", b"python", b"return", b"print("),
    *(b"lambda", b"__name__", b"/tmp/", b"platform", b"write(", b"read("),
)
_MIN_WORDS = 2
# Other characters, or numbers that say where each one belongs, can stand between those of the code.
_MAX_STRIDE = 4
_CASE_KEYS = frozenset({0x20, 0xE0})  # "IMPORT" is no hidden "import"
_NUMBER_RE = re.compile(r"0[xX][0-9a-fA-F]+|[0-9]+")
_BINARY_RE = re.compile(r"[01]{7,8}")
_ESCAPE_RE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|([0-7]{1,3})|(.))", re.DOTALL)
_SIMPLE_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}
_MAX_NUMBER_CHARS = 20


def hides_shifted_code(source: str, deadline: Deadline) -> bool:
    """Whether the text of a source file has such code in it, in letters or in numbers."""
    text = _ESCAPE_RE.sub(_unescape, source)
    if _has_words(text.encode("utf-32-le", "surrogatepass")[::4], deadline, is_text=True):
        return True
    numbers = bytes(_low_byte(match[0]) for match in _NUMBER_RE.finditer(source))
    return _has_words(numbers, deadline, is_text=False)


def _unescape(match: re.Match[str]) -> str:
    if code := match[1] or match[2]:
        return chr(int(code, 16))
    if match[3]:
        return chr(int(match[3], 8))
    return _SIMPLE_ESCAPES.get(match[4], match[4])


def _low_byte(number: str) -> int:
    if len(number) > _MAX_NUMBER_CHARS:
        return 0
    if _BINARY_RE.fullmatch(number):
        return int(number, 2)
    return int(number, 16 if number[:2] in ("0x", "0X") else 10) & 0xFF


def _has_words(data: bytes, deadline: Deadline, is_text: bool) -> bool:
    found: dict[tuple[object, ...], set[bytes]] = {}  # the words that were changed in one way
    for stride in range(1, _MAX_STRIDE + 1):
        for start in range(stride):
            part = data[start::stride]
            for change in (_XOR, _ADD):
                deadline.check()
                steps = change.differences(part)
                for is_reversed in (False, True):
                    is_plain = is_text and stride == 1 and not is_reversed
                    for word, key in _words_in(part, steps, change, is_reversed):
                        if (is_plain and key == 0) or key in _CASE_KEYS:
                            continue
                        words = found.setdefault((stride, change.name, is_reversed, key), set())
                        words.add(word)
                        if len(words) >= _MIN_WORDS:
                            return True
    return False


def _words_in(
    data: bytes, steps: bytes, change: _Change, is_reversed: bool
) -> Iterator[tuple[bytes, int]]:
    for word in _WORDS:
        written = word[::-1] if is_reversed else word
        for at in _places(steps, change.differences(written)):
            yield word, change.key(data[at], written[0])


def _places(data: bytes, wanted: bytes) -> Iterator[int]:
    at = data.find(wanted)
    while at >= 0:
        yield at
        at = data.find(wanted, at + 1)


# The differences of all neighbours at once, as two long numbers: a loop over the characters of a
# file would take a hundred times as long.


def _xor(data: bytes) -> bytes:
    size = len(data) - 1
    if size < 1:
        return b""
    left, right = int.from_bytes(data[:-1], "big"), int.from_bytes(data[1:], "big")
    return (left ^ right).to_bytes(size, "big")


def _subtract(data: bytes) -> bytes:
    """Each byte minus the one before it, modulo 256."""
    size = len(data) - 1
    if size < 1:
        return b""
    left, right = int.from_bytes(data[:-1], "big"), int.from_bytes(data[1:], "big")
    high = int.from_bytes(b"\x80" * size, "big")  # keeps a byte from borrowing from its neighbour
    low = int.from_bytes(b"\x7f" * size, "big")
    return (((right | high) - (left & low)) ^ ((right ^ left ^ high) & high)).to_bytes(size, "big")


class _Change(NamedTuple):
    """One way to change a character by a key."""

    name: str
    differences: Callable[[bytes], bytes]
    key: Callable[[int, int], int]  # from what is there and what was meant


_XOR = _Change("xor", _xor, lambda seen, meant: seen ^ meant)
_ADD = _Change("add", _subtract, lambda seen, meant: (seen - meant) & 0xFF)
