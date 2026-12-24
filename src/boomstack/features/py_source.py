"""Read the text of a Python file in the encoding in which Python reads it.

A comment in the first two lines can name the encoding of a file. With some encodings the code that
runs is not the code that the bytes seem to show: in UTF-7 and in "unicode_escape", a line that
looks like a comment can contain a line break and a statement. Only encodings that leave ASCII
characters as they are get decoded here. For any other one the file counts as not read.
"""

from __future__ import annotations

import encodings
import re
from dataclasses import dataclass
from encodings.aliases import aliases

from ..models import ArchiveFile

_BOM = b"\xef\xbb\xbf"
_DECLARATION_RE = re.compile(rb"[ \t\f]*+#.*?coding[:=][ \t]*+([-\w.]+)", re.DOTALL)
_NO_CODE_RE = re.compile(rb"[ \t\f\r]*+(?:#.*)?\Z", re.DOTALL)

# Python has more codecs, and packages can add their own. "mbcs" is missing on purpose: it stands
# for whatever the Windows machine is set to.
_ASCII_COMPATIBLE = frozenset(
    {
        "ascii",
        "utf_8",
        "latin_1",
        *(f"iso8859_{part}" for part in (*range(2, 12), *range(13, 17))),
        *(f"cp{page}" for page in range(1250, 1259)),
        *("cp437", "cp850", "cp852", "cp866", "koi8_r", "koi8_u", "mac_roman"),
        # In these, the second byte of a character can be that of a backslash or a letter.
        *("gb2312", "gbk", "gb18030", "big5", "cp950", "shift_jis", "cp932"),
        *("euc_jp", "euc_kr", "cp949"),
    }
)


@dataclass(frozen=True, slots=True)
class PythonSource:
    text: str  # lines end in "\n"
    # The declared encoding if it is not one that is read here. The text is then what the bytes
    # look like in UTF-8, which may not be the code that runs.
    unread_encoding: str = ""


def file_bytes(file: ArchiveFile) -> bytes | None:
    """The bytes of a file of the archive, or None if they were not read."""
    if file.data is not None:
        return file.data
    return None if file.text is None else file.text.encode("utf-8")


def read_source(raw: bytes) -> PythonSource:
    if raw.startswith(_BOM):
        # Python refuses a file with this mark that names another encoding than UTF-8.
        return PythonSource(_as_python_reads(raw[len(_BOM) :].decode("utf-8", "replace")))
    # An import ends a line at a carriage return as well. tokenize.open(), with which build tools
    # read setup.py, does not.
    declared = {
        _declared_encoding(raw.split(b"\n", 2)[:2]),
        _declared_encoding(re.split(rb"\r\n|\r|\n", raw, maxsplit=2)[:2]),
    }
    codecs = {_codec(name) for name in declared}
    if len(codecs) == 1 and (codec := codecs.pop()):
        return PythonSource(_as_python_reads(raw.decode(codec, "replace")))
    unread = " or ".join(sorted(declared))
    return PythonSource(_as_python_reads(raw.decode("utf-8", "replace")), unread)


def _declared_encoding(first_lines: list[bytes]) -> str:
    for line in first_lines:
        if match := _DECLARATION_RE.match(line):
            return match.group(1).decode("ascii")
        if not _NO_CODE_RE.match(line):
            break  # a declaration in the second line only counts if the first has no code
    return "utf-8"


def _codec(declared: str) -> str:
    """The codec Python uses for the declared name, or "" if it is not one that is read here."""
    name = declared[:12].lower().replace("_", "-")
    # Python takes "utf-8-unix" and the like, which editors write, for the encoding itself.
    if name == "utf-8" or name.startswith("utf-8-"):
        return "utf_8"
    if re.match(r"(?:latin-1|iso-8859-1|iso-latin-1)(?:-|\Z)", name):
        return "latin_1"
    name = encodings.normalize_encoding(declared).lower()
    codec = aliases.get(name) or aliases.get(name.replace(".", "_")) or name
    return codec if codec in _ASCII_COMPATIBLE else ""


def _as_python_reads(text: str) -> str:
    # Python refuses a file with a zero byte. The parser would take it for the end of the file.
    return text.replace("\r\n", "\n").replace("\r", "\n").replace("\0", " ")
