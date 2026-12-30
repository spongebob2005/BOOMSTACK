"""Measure the AI checks on public data that others wrote; write docs/ai-evaluation.md.

Two questions: how much sensitive data would still reach a service after the guardrails, and how
many ordinary prompts are flagged. The first uses records with every sensitive value marked, the
second real prompts to ChatGPT. Each has a calibration half, which may be read to improve the
patterns, and a test half, of which only totals are looked at until the patterns are final.

The steps, from the repository root::

    uv run --no-project --with pyarrow python -m tools.ai_evaluation sample
    python -m tools.ai_evaluation measure
    python -m tools.ai_evaluation review calibration
    python -m tools.ai_evaluation report

``sample`` reads the downloaded files (see ``SOURCES``) in ``CACHE``. The prompts are of real
people, so they stay there: the repository gets ids, kinds and counts, never a text or a value.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

CACHE = Path.home() / ".cache" / "boomstack-ai-evaluation"
RESULTS = Path("evaluation/ai-results.jsonl")
SEED = "boomstack-ai-2026-12-30"
RECORDS = 3000  # per file of marked records
PROMPTS = 5000  # per file of real prompts

# File in CACHE -> (dataset, revision, path there, half, sha256)
SOURCES = {
    "nemotron-train": (
        "nvidia/Nemotron-PII",
        "b70ffaf5ff39e079776134c5bf4381f00a9fd1ed",
        "data/train-00000-of-00001.parquet",
        "calibration",
        "9cb1a88c339ab84ddbc35ccdde4f6bb713300f5585881f9e02b8db1e0dfdbece",
    ),
    "nemotron-test": (
        "nvidia/Nemotron-PII",
        "b70ffaf5ff39e079776134c5bf4381f00a9fd1ed",
        "data/test-00000-of-00001.parquet",
        "test",
        "1a4b0512ecb5370f0992d29d0f9c07351e6de13f0d7ea33bb18cecb984780247",
    ),
    # Added after the first scoring of gretel-test, to learn from.
    "gretel-validation": (
        "gretelai/gretel-pii-masking-en-v1",
        "e06eb1499ca8d54470f085021cd8e54f9efac7fd",
        "data/validation-00000-of-00001.parquet",
        "calibration",
        "3de64be0dddd0dc8a6a1a1368533cc1efe8a9ec290f87feaa064e4e78a5d22b8",
    ),
    "gretel-test": (
        "gretelai/gretel-pii-masking-en-v1",
        "e06eb1499ca8d54470f085021cd8e54f9efac7fd",
        "data/test-00000-of-00001.parquet",
        "test",
        "c89a6bffa838edb0f2fc6686bf35da4930944519ac97308b0b6e32298594b5b1",
    ),
    "wildchat-first": (
        "allenai/WildChat-1M",
        "f12f35c1a0a6084770f68fa40a6167d36b1984e1",
        "data/train-00000-of-00014.parquet",
        "calibration",
        "26f20268b34238aa38fe898eed618232c1f6be52371ea398e1bbd983f15c1882",
    ),
    "wildchat-last": (
        "allenai/WildChat-1M",
        "f12f35c1a0a6084770f68fa40a6167d36b1984e1",
        "data/train-00013-of-00014.parquet",
        "test",
        "440be579bf012a6e98d179b8dd0bedd73634e5527f7000c067d19c88b5cefa6c",
    ),
}

# The groups were fixed from the names of the labels, before anything was measured.
# What BOOM STACK looks for, by the name used in the report.
LOOKED_FOR = {
    "email": "Email address",
    "phone_number": "Phone number",
    "fax_number": "Phone number",
    "credit_debit_card": "Payment card",
    "credit_card_number": "Payment card",
    "ssn": "Social security number",
    "password": "Password",
    "pin": "PIN",
    "api_key": "API key",
}
# Says something about a person only together with other data, or is public.
CONTEXT = frozenset(
    {
        "company_name",
        "date",
        "time",
        "date_time",
        "url",
        "country",
        "state",
        "county",
        "city",
        "postcode",
        "occupation",
        "education_level",
        "employment_status",
        "language",
        "coordinate",
    }
)
BAD_CHECKSUM = "Payment card, wrong check digit"


def _rank(name: str) -> str:
    return hashlib.sha256(f"{SEED}/{name}".encode()).hexdigest()


# sample: from the downloaded files to one JSON line per text


def _marked(file: str) -> Iterator[dict[str, Any]]:
    import pyarrow.parquet as pq

    old = file.startswith("gretel")
    columns = ["uid", "text", "entities" if old else "spans"]
    for row in pq.read_table(CACHE / f"{file}.parquet", columns=columns).to_pylist():
        yield {"id": row["uid"], "text": row["text"], "marks": row[columns[2]]}


def _prompts(file: str) -> Iterator[dict[str, Any]]:
    import pyarrow.parquet as pq

    people = set()
    columns = ["conversation_hash", "conversation"]
    for batch in pq.ParquetFile(CACHE / f"{file}.parquet").iter_batches(500, columns=columns):
        for row in batch.to_pylist():
            first = row["conversation"][0]
            person = first["hashed_ip"]
            if first["role"] == "user" and first["content"].strip() and person not in people:
                people.add(person)  # one prompt for each address, so nobody counts twice
                yield {
                    "id": row["conversation_hash"],
                    "text": first["content"],
                    "language": first["language"],
                }


def _spans(text: str, marks: list[dict[str, Any]]) -> tuple[list[list[Any]], int]:
    """[label, start, end] for each marked value, and how many marks do not fit the text."""
    spans, lost = [], 0
    for mark in marks:
        if "label" in mark:
            fits = text[mark["start"] : mark["end"]] == str(mark["text"])
            spans += [[mark["label"], mark["start"], mark["end"]]] if fits else []
            lost += not fits
            continue
        value = mark["entity"].strip()
        places = [m.span() for m in re.finditer(rf"(?<!\w){re.escape(value)}(?!\w)", text)]
        spans += [[mark["types"][0], *place] for place in places if value]
        lost += not (value and places)
    return spans, lost


def _sample() -> None:
    # Texts and ids, so that nothing is there twice. A record of Nemotron-PII comes in a US and an
    # international version that share values and the id.
    used: set[str] = set()
    for file, (_, _, _, half, sha256) in SOURCES.items():
        with (CACHE / f"{file}.parquet").open("rb") as source:
            if hashlib.file_digest(source, "sha256").hexdigest() != sha256:
                raise SystemExit(f"{file}.parquet is not the file this evaluation was made with")
        real = file.startswith("wildchat")
        rows, lost, repeated = [], 0, 0
        for row in sorted(
            (_prompts if real else _marked)(file), key=lambda r: _rank(r["id"] + r["text"])
        ):
            if used & {row["id"], row["text"]}:
                repeated += 1
                continue
            used |= {row["id"], row["text"]}
            if not real:
                row["spans"], missing = _spans(row["text"], ast.literal_eval(row.pop("marks")))
                lost += missing
            rows.append({"file": file, "half": half, **row})
            if len(rows) == (PROMPTS if real else RECORDS):
                break
        lines = (json.dumps(row, ensure_ascii=False) + "\n" for row in rows)
        (CACHE / f"{file}.jsonl").write_text("".join(lines), encoding="utf-8")
        print(f"{file}: {len(rows)} texts, {repeated} repeated, {lost} marks do not fit")


def _samples() -> Iterable[dict[str, Any]]:
    for file in SOURCES:
        with (CACHE / f"{file}.jsonl").open(encoding="utf-8") as lines:
            yield from map(json.loads, lines)


def main(argv: list[str] | None = None) -> int:
    if (argv or sys.argv[1:])[:1] == ["sample"]:  # runs without BOOM STACK's own dependencies
        _sample()
        return 0
    from . import ai_evaluation_report as report

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("step", choices=["sample", "measure", "review", "report"])
    parser.add_argument("half", nargs="?", choices=["calibration", "test"], default="calibration")
    args = parser.parse_args(argv)
    if args.step == "report":
        report.write()
    else:
        {"measure": report.measure, "review": report.review}[args.step](args.half)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
