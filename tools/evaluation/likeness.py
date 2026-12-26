"""Find packages that are copies of each other, so that a mass upload does not count many times."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from typing import Any

_CODE = (".js", ".cjs", ".mjs", ".ts", ".py", ".pth", ".sh", ".bat", ".ps1")
_TOKEN_RE = re.compile(r"[A-Za-z_]\w*|[^\s\w]")
_MAX_TEXT = 400_000
_SKETCH = 128
_SAME = 0.7  # share of their code that two copies have in common, estimated
_LARGE = 2000  # characters from which one identical file makes two hijacked packages alike


def _hash(text: str) -> int:
    return int.from_bytes(hashlib.blake2b(text.encode(), digest_size=6).digest())


def sketch(files: dict[str, bytes], name: str) -> dict[str, Any]:
    """A fingerprint of the code in a package. It leaves out numbers and the name of the package."""
    code = {p: d for p, d in files.items() if p.lower().endswith(_CODE)}
    texts = {p: d.decode("utf-8", "replace") for p, d in sorted(code.items())}
    if "package.json" in files:
        try:
            manifest = json.loads(files["package.json"])
            texts["scripts"] = json.dumps(manifest.get("scripts") or {}, sort_keys=True)
        except (ValueError, AttributeError):
            pass
    large, windows, left = set(), set(), _MAX_TEXT
    for text in texts.values():
        plain = text[: max(left, 0)].replace(name, "")
        left -= len(text)
        tokens = [t for t in _TOKEN_RE.findall(plain) if not t.isdigit()]
        windows |= {_hash(" ".join(tokens[i : i + 5])) for i in range(max(1, len(tokens) - 4))}
        if len(text) >= _LARGE:
            large.add(_hash(text.replace(name, "")))
    return {"sketch": sorted(windows)[:_SKETCH], "large": sorted(large)}


def likeness(a: Sequence[int], b: Sequence[int]) -> float:
    """The estimated share of what two packages have together that they have in common."""
    union = sorted({*a, *b})[:_SKETCH]
    return len({*a} & {*b} & {*union}) / len(union) if union else 1.0


def groups(rows: Sequence[dict[str, Any]]) -> list[int]:
    """A number for each row; copies get the same one."""
    parent = [*range(len(rows))]

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i, a in enumerate(rows):
        for j in range(i):
            b = rows[j]
            if a["ecosystem"] != b["ecosystem"] or find(i) == find(j):
                continue
            hijacked = a["label"] == b["label"] == "compromised"
            if likeness(a["sketch"], b["sketch"]) >= _SAME or (
                hijacked and {*a["large"]} & {*b["large"]}
            ):
                parent[find(i)] = find(j)
    return [find(i) for i in range(len(rows))]
