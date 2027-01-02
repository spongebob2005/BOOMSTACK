"""Recognise code and data that a source file carries in encoded form.

What an encoded text says is only known once it is decoded, so a candidate is decoded and judged by
what comes out: readable text, compressed data, compiled Python, a pickle or a program. Identifiers,
hashes, keys and pictures give none of these. Nothing is run or unpacked; of compressed data, only
the first bytes are looked at.
"""

from __future__ import annotations

import base64
import binascii
import pickletools
import re
import unicodedata
import zlib
from collections.abc import Callable, Iterator
from functools import partial

MIN_ENCODED_CHARS = 24
# The start of a long text shows what it is.
_SAMPLE_CHARS = 4096
_MIN_WRAPPED_LINES = 4
_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{24,}+={0,2}|={0,2}[A-Za-z0-9+/_-]{24,}+")
# Texts in these encodings hold nearly every character except spaces and quotes.
_BASE85_RE = re.compile(r"[!-~]{40,}+")
_HEX_RE = re.compile(r"[0-9A-Fa-f]++")
_BASE32_RE = re.compile(r"[A-Z2-7]++={0,6}")
_HEX_START_RE = re.compile(r"\s*+(?:\\x|0x)?[0-9A-Fa-f]{2}(?:\\x|0x|[\s:,])")
# Encrypted by the Fernet recipe of the "cryptography" package, always in base64: it starts with a
# version, and a time that is between 2012 and 2038.
_FERNET_RE = re.compile(r"(?<![A-Za-z0-9+/_-])gAAAAAB[Q-Za-z0-9_-][A-Za-z0-9_-]{60,}+")
_SPACED_HEX_RE = re.compile(r"(?:\\x|0x|[\s:,])++")

_MIN_BINARY_BYTES = 16
# A hash or a key of up to 64 bytes, which is 70 when its base64 form is read as base85. One in some
# ten thousand of these starts like packed data by chance, so for so little data the start is not
# enough.
_MAX_KEY_BYTES = 80
_ALL_PRINTABLE_BELOW = 24  # bytes; of fewer, nine in ten can be printable by chance
_MAGICS = (
    (b"\x1f\x8b\x08", "gzip"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"]\x00\x00", "lzma"),
    (b"PK\x03\x04", "zip"),
    (b"\x7fELF", "program"),
    (b"\xcf\xfa\xed\xfe", "program"),
    (b"\xca\xfe\xba\xbe", "program"),
    # A code object as "marshal" writes it, with and without the mark for a reference.
    (b"\xe3\x00\x00\x00\x00", "compiled Python"),
    (b"c\x00\x00\x00\x00", "compiled Python"),
)
_BZIP2_RE = re.compile(rb"BZh[1-9](?:1AY&SY|\x17rE8P\x90)")
_PICKLE_RE = re.compile(rb"\x80[\x02-\x05](?:\x95.{8}|[c(\]}\x8c])", re.DOTALL)
_NAME_IN_PICKLE_RE = re.compile(r"[\w. ]{2,}", re.ASCII)
_MAX_FRAME_BYTES = 1 << 24


# A character written as an escape, in any of the ways Python has.
_ESCAPED_RE = re.compile(
    r"\\(?:x([0-9A-Fa-f]{2})|u00([0-9A-Fa-f]{2})|U000000([0-9A-Fa-f]{2})|([0-7]{2,3})"
    r"|N\{((?:LATIN|DIGIT)[^{}\n]{1,40})\}|.)",
    re.DOTALL,
)
# Escapes are for characters that cannot be typed. Binary data has a few letters and digits among
# them by chance, and the grey tones of a palette come in threes; hidden text has little else.
_MIN_HIDDEN = 6
_MIN_HIDDEN_IN_A_ROW = 8
_MIN_DIFFERENT = 5
_MIN_LETTERS = 3


def _number(escape: re.Match[str]) -> int:
    """The code of the character, or 0 for "\\n" and the like."""
    if code := escape[1] or escape[2] or escape[3]:
        return int(code, 16)
    if escape[4]:
        return int(escape[4], 8)
    try:
        return ord(unicodedata.lookup(escape[5])) if escape[5] else 0
    except KeyError:
        return 0


def hides_text_in_escapes(written: str) -> bool:
    """Whether ``written``, as it is in the source, has letters and digits written as escapes."""
    if "\\" not in written:
        return False
    escapes = hidden = letters = last = end = 0
    in_a_row: list[int] = []
    for match in _ESCAPED_RE.finditer(written):
        number = _number(match)
        if not number:
            continue
        escapes += 1
        if not (number < 127 and chr(number).isalnum()):
            continue
        if number != last:
            hidden += 1
            letters += chr(number).isalpha()
        last = number
        if match.start() != end:
            in_a_row.clear()
        in_a_row.append(number)
        end = match.end()
        if len(in_a_row) == _MIN_HIDDEN_IN_A_ROW:
            if letters >= _MIN_LETTERS and len(set(in_a_row)) >= _MIN_DIFFERENT:
                return True
            in_a_row.pop(0)
    return letters >= _MIN_LETTERS and hidden >= max(_MIN_HIDDEN, 0.6 * escapes)


def binary_payload(data: bytes) -> str:
    """What packed or compiled content ``data`` starts with, or ""."""
    if len(data) < _MIN_BINARY_BYTES:
        return ""
    for magic, name in _MAGICS:
        if data.startswith(magic):
            return name
    if data.startswith(b"MZ") and b"\0\0\0" in data[:64]:
        return "program"
    if _BZIP2_RE.match(data):
        return "bzip2"
    if _PICKLE_RE.match(data) and (len(data) > _MAX_KEY_BYTES or _is_pickle(data)):
        return "pickle"
    return "zlib" if _inflates(data) else ""


def _inflates(data: bytes) -> bool:
    """Whether zlib accepts the start, as its two-byte mark alone is too common."""
    is_short = len(data) <= _MAX_KEY_BYTES
    stream = zlib.decompressobj()
    try:
        content = stream.decompress(data[:_SAMPLE_CHARS], _SAMPLE_CHARS if is_short else 64)
    except zlib.error:
        return False
    # Code can unpack data of which the end is missing, so what comes out counts as well.
    return len(content) > 0 and (not is_short or stream.eof or _is_text(content))


def _is_pickle(data: bytes) -> bool:
    """Whether the instructions of a pickle go on to its end, or as far as a name or the length of
    what follows. Code can add the rest later, and random bytes have neither."""
    try:
        for opcode, argument, _ in pickletools.genops(data):
            if opcode.name == "STOP":
                return True
            if isinstance(argument, str) and _NAME_IN_PICKLE_RE.fullmatch(argument):
                return True
            if opcode.name == "FRAME" and argument < _MAX_FRAME_BYTES:
                return True
    except UnicodeDecodeError:  # Python also reads some texts that this module refuses
        return b"." in data
    except (ValueError, OverflowError):
        pass
    return False


def _is_text(data: bytes) -> bool:
    if len(data) < _MIN_BINARY_BYTES:
        return False
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    share = 1.0 if len(data) < _ALL_PRINTABLE_BELOW else 0.9
    return printable >= share * len(data)


def _content(data: bytes) -> str:
    return "text" if _is_text(data) else binary_payload(data)


def _base64(text: str) -> bytes:
    text = text.strip("=").replace("-", "+").replace("_", "/")
    if len(text) % 4 == 1:  # not a whole byte
        text = text[:-1]
    return base64.b64decode(text + "=" * (-len(text) % 4))


def _base32(text: str) -> bytes:
    text = text.strip("=")
    while len(text) % 8 in (1, 3, 6):
        text = text[:-1]
    return base64.b32decode(text + "=" * (-len(text) % 8))


def _base85(decode: Callable[[str], bytes], text: str) -> bytes:
    try:
        return decode(text)
    except ValueError:  # the last characters do not belong to it
        return decode(text[: len(text) // 5 * 5])


def _decoders(text: str) -> Iterator[tuple[str, Callable[[str], bytes]]]:
    if _HEX_RE.fullmatch(text) and not text.isdecimal():  # the digits of a number
        yield "hex", lambda t: bytes.fromhex(t[: len(t) // 2 * 2])
    if _BASE32_RE.fullmatch(text):
        yield "base32", _base32
    yield "base64", _base64


def _decoded(name: str, decode: Callable[[str], bytes], text: str) -> str:
    try:
        content = _content(decode(text))
    except (ValueError, binascii.Error):
        return ""
    return f"{name}, {content}" if content else ""


def encoded_payload(text: str) -> str:
    """How a payload in ``text`` is encoded and what it is, such as "base64, text", or ""."""
    if len(text) < MIN_ENCODED_CHARS:
        return ""
    if _FERNET_RE.search(text):
        return "encrypted text"
    text = _unwrapped(text)
    for match in _TOKEN_RE.finditer(text):
        token = match.group()[:_SAMPLE_CHARS]
        for name, decode in _decoders(token.strip("=")):
            # A piece of a longer text can start in the middle of a group of four.
            for start in range(4 if name == "base64" else 1):
                if found := _decoded(name, decode, token[start:]):
                    return found
        backwards = match.group()[: -_SAMPLE_CHARS - 1 : -1]
        for name, decode in _decoders(backwards.strip("=")):
            if found := _decoded(name, decode, backwards):
                return f"reversed {found}"
    return _other_encodings(text)


def _unwrapped(text: str) -> str:
    """Encoded data that is broken into lines, as one line: only its start says what it is, and
    somewhere inside a picture or a font, a line can hold readable text."""
    lines = text.split()
    if len(lines) < _MIN_WRAPPED_LINES or len(set(map(len, lines[:-1]))) > 1:
        return text
    joined = "".join(lines)
    return joined if _TOKEN_RE.fullmatch(joined) else text


def _other_encodings(text: str) -> str:
    if match := _BASE85_RE.fullmatch(text):
        token = match.group()[: _SAMPLE_CHARS // 5 * 5]
        for name, decode in (("base85", base64.b85decode), ("ascii85", base64.a85decode)):
            if found := _decoded(name, partial(_base85, decode), token):
                return found
    sample = text[:_SAMPLE_CHARS]
    if not _HEX_START_RE.match(sample):
        return ""
    plain = _SPACED_HEX_RE.sub("", sample)
    if len(plain) >= 2 * MIN_ENCODED_CHARS:
        return _decoded("hex", lambda t: bytes.fromhex(t[: len(t) // 2 * 2]), plain)
    return ""
