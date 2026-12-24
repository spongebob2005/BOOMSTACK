"""How Node reads the text of an address where it expects a URL.

``import`` takes "./x.js" for a URL, and so does every target in "exports" and "imports". The rules
are those of the URL standard: some characters are dropped, "?" and "#" end the path, and
"%2e" is a dot. A scan that takes the text for a plain path looks for a file that does not exist.
"""

from __future__ import annotations

import base64
import binascii
import re
from urllib.parse import unquote, unquote_to_bytes

_DROPPED = str.maketrans("", "", "\t\n\r")
_TRIMMED = "".join(map(chr, range(0x21)))  # control characters and the space, at both ends
_DATA_RE = re.compile(r"data:([^,]*),([^#]*)", re.IGNORECASE)


def _address(text: str) -> str:
    return text.translate(_DROPPED).strip(_TRIMMED)


def url_path(text: str) -> str:
    """The path that a relative URL such as "./x%2ejs?v=1" leads to."""
    path = _address(text).partition("?")[0].partition("#")[0]
    return unquote(path).replace("\\", "/")


def is_data_url(text: str) -> bool:
    return _address(text)[:5].lower() == "data:"


def data_url_code(text: str) -> str | None:
    """The code in a module address such as "data:text/javascript,run()", or None if unreadable.

    It is "" for JSON, which does nothing when it is loaded.
    """
    match = _DATA_RE.match(_address(text))
    if match is None:
        return None
    kind, body = match.group(1).lower(), unquote_to_bytes(match.group(2))
    if "json" in kind:
        return ""
    if "wasm" in kind:
        return None
    if kind.endswith(";base64"):
        encoded = body.translate(bytes.maketrans(b"-_", b"+/")).partition(b"=")[0]
        try:
            body = base64.b64decode(encoded + b"=" * (-len(encoded) % 4))
        except binascii.Error:
            return None
    return body.decode("utf-8", "replace")
