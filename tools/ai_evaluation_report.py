"""The steps of ``tools.ai_evaluation`` that run BOOM STACK: measure, review and report."""

from __future__ import annotations

import json
import platform
import tempfile
import textwrap
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Any

from boomstack import __version__
from boomstack.shadow_ai.detect import PLACEHOLDER_RE, find_sensitive, without_overlaps
from boomstack.shadow_ai.guard import Placeholders, check_call
from boomstack.shadow_ai.policy import AiPolicy

from .ai_benchmark import _call, _policy
from .ai_evaluation import BAD_CHECKSUM, CONTEXT, LOOKED_FOR, RESULTS, SOURCES, _samples
from .benchmark import _git_commit
from .evaluation.measure import Rate, rate

Row = dict[str, Any]
OUTPUT = Path("docs/ai-evaluation.md")
EARLIER = Path("evaluation/ai-earlier-scores.json")
JUDGED = Path("evaluation/ai-judged.json")
OUTCOMES = ("removed", "partly", "sent")
EVERYTHING_LOOKED_FOR = "Everything it looks for"
EVERY_IDENTIFIER = "Every identifier"


@cache
def _approving_policy() -> AiPolicy:
    """The default policy with the called service approved, so that only the content counts."""
    with tempfile.TemporaryDirectory(prefix="boomstack-ai-evaluation-") as folder:
        return _policy(Path(folder))


def sent_characters(text: str, sent: str, placeholders: Placeholders) -> list[bool]:
    """For each character of ``text``, whether it is still in ``sent``."""
    mask: list[bool] = []

    def walk(part: str, visible: bool) -> None:
        position = 0
        for token in PLACEHOLDER_RE.finditer(part):
            known = placeholders.lookup(token[0])
            if known is None:  # the text itself had something that looks like a placeholder
                continue
            mask.extend([visible] * (token.start() - position))
            walk(known[1], False)  # a value found in a later pass can hold an earlier token
            position = token.end()
        mask.extend([visible] * (len(part) - position))

    walk(sent, True)
    kept = "".join(c for c, visible in zip(text, mask, strict=True) if visible)
    if kept != PLACEHOLDER_RE.sub(lambda t: "" if placeholders.lookup(t[0]) else t[0], sent):
        raise ValueError("the guarded text does not match the original")
    return mask


def outcome(value: str, sent: list[bool]) -> str:
    """Whether the letters and digits of a value were removed, partly sent or sent."""
    seen = [s for c, s in zip(value, sent, strict=True) if c.isalnum()] or sent
    if not any(seen):
        return "removed"
    return "sent" if all(seen) else "partly"


def _check_digit_fits(number: str) -> bool:
    digits = [int(c) for c in reversed(number) if c.isdigit()]
    doubled = (d * 2 - 9 * (d > 4) for d in digits[1::2])
    return (sum(digits[::2]) + sum(doubled)) % 10 == 0


def _measured(sample: Row) -> Row:
    """What was found in one text and, for marked values, how many of each kind were sent."""
    policy, text = _approving_policy(), sample["text"]
    verdict = check_call(_call(text), policy.services[0], policy)
    row = {"id": sample["id"][:16], "file": sample["file"], "kinds": sorted(verdict.counts)}
    if "spans" not in sample:
        return row
    if verdict.body is None:
        mask = [False] * len(text)
    else:
        guarded = verdict.body["messages"][0]["content"]
        mask = sent_characters(text, guarded, verdict.placeholders)
    values: dict[str, list[int]] = {}
    for label, start, end in sample["spans"]:
        name = value_kind(label, text[start:end])
        if name in CONTEXT:
            continue
        counts = values.setdefault(name, [0] * len(OUTCOMES))
        counts[OUTCOMES.index(outcome(text[start:end], mask[start:end]))] += 1
    return row | {"values": values}


def value_kind(label: str, value: str) -> str:
    name = LOOKED_FOR.get(label, label)
    return BAD_CHECKSUM if name == "Payment card" and not _check_digit_fits(value) else name


def measure(half: str) -> None:
    with ProcessPoolExecutor() as pool:
        rows = list(pool.map(_measured, _samples(), chunksize=50))
    RESULTS.write_bytes("".join(json.dumps(row) + "\n" for row in rows).encode())
    print(json.dumps(scores([row for row in rows if SOURCES[row["file"]][3] == half]), indent=1))


def _results() -> list[Row]:
    return [json.loads(line) for line in RESULTS.read_text("utf-8").splitlines()]


def removed(rows: list[Row], wanted: Callable[[str], bool]) -> tuple[int, Rate]:
    """How many values of the wanted kinds there are, and the share that was removed completely.

    Each text has one vote, because the values of one text are found or missed together.
    """
    votes = [
        {"group": group, "removed": number == 0}
        for group, row in enumerate(rows)
        for name, counts in row.get("values", {}).items()
        if wanted(name)
        for number, count in enumerate(counts)
        for _ in range(count)
    ]
    return len(votes), rate(votes, lambda vote: vote["removed"])


LOOKED_FOR_NAMES = tuple(dict.fromkeys(LOOKED_FOR.values()))
GROUPS: dict[str, Callable[[str], bool]] = {
    **{n: (lambda name, n=n: name == n) for n in (*LOOKED_FOR_NAMES, BAD_CHECKSUM)},
    EVERYTHING_LOOKED_FOR: lambda name: name in LOOKED_FOR_NAMES,
    EVERY_IDENTIFIER: lambda name: True,
}


def scores(rows: list[Row]) -> dict[str, dict[str, Any]]:
    """File -> group of values -> [number, share removed and its margin], or the prompts flagged."""
    result: dict[str, dict[str, Any]] = {}
    for file in dict.fromkeys(row["file"] for row in rows):
        part = [row for row in rows if row["file"] == file]
        if "values" not in part[0]:
            result[file] = {"prompts": len(part), "flagged": sum(bool(r["kinds"]) for r in part)}
            continue
        found = {name: removed(part, wanted) for name, wanted in GROUPS.items()}
        result[file] = {name: [n, str(share)] for name, (n, share) in found.items()}
    return result


def review(half: str) -> None:
    """Print what is flagged in the real prompts of one half, and the marked values still sent."""
    policy = _approving_policy()
    for sample in _samples():
        text, name = sample["text"], sample["id"][:16]
        if SOURCES[sample["file"]][3] != half:
            continue
        if "spans" not in sample:
            for match in without_overlaps(find_sensitive(text)):
                before, after = text[: match.start][-70:], text[match.end :][:30]
                print(f"{name} {match.kind.signal} {f'{before}>>>{match.value[:80]}<<<{after}'!r}")
            continue
        verdict = check_call(_call(text), policy.services[0], policy)
        if verdict.body is None:
            continue
        guarded = verdict.body["messages"][0]["content"]
        mask = sent_characters(text, guarded, verdict.placeholders)
        for label, start, end in sample["spans"]:
            result = outcome(text[start:end], mask[start:end])
            kind = value_kind(label, text[start:end])
            if kind in LOOKED_FOR_NAMES and result != "removed":
                print(
                    f"{name} {kind}, {result}: {f'{text[:start][-50:]}>>>{text[start:end]}<<<'!r}"
                )


def _item(text: str) -> list[str]:
    return textwrap.wrap(f"- {text}", 98, subsequent_indent="  ", break_on_hyphens=False)


def render(rows: list[Row], earlier: dict[str, Any], judged: dict[str, Any], commit: str) -> str:
    now = scores(rows)
    first, second = earlier["first"], earlier["second"]
    marked = ("nemotron-test", "gretel-test")
    prompts = now["wildchat-last"]
    flagged = {r["id"] for r in rows if r["file"] == "wildchat-last" and r["kinds"]}
    if flagged != set(judged):
        raise SystemExit("evaluation/ai-judged.json does not cover the flagged prompts")
    wrong = [why for verdict, why in judged.values() if verdict == "wrong"]
    public = sum(verdict == "public" for verdict, _ in judged.values())
    total = prompts["prompts"]
    most = Rate(len(wrong) / total, total, total).interval[1]
    others: Counter[str] = Counter()
    for row in rows:
        if row["file"] == "nemotron-test":
            others.update({n: sum(c) for n, c in row["values"].items()})
    missed_kinds = [n for n, _ in others.most_common() if n not in GROUPS]
    lines = [
        "# Accuracy of the AI checks",
        "",
        "How much sensitive data still reaches an AI service after the guardrails, and how often",
        "an ordinary prompt is flagged. Measured on public data that others wrote.",
        "",
        "Generated by `python -m tools.ai_evaluation report`, which computed every number below",
        "except where it says that something was judged by reading.",
        "",
        f"- Date: {datetime.now(UTC):%Y-%m-%d} UTC; BoomStack {__version__}, commit {commit}",
        f"- Python {platform.python_version()} on {platform.platform()}",
        "- The default policy with the called service approved, so that only the content counts",
        "",
        "## Result",
        "",
        "The share of marked values that were removed completely before the call was sent. If one",
        "letter or digit of a value was still sent, it counts as not removed. Each text has one",
        "vote, and the range is the 95 % margin of error. These records played no part in making",
        "the patterns.",
        "",
        "| Kind of value | Nemotron-PII | Removed | Gretel | Removed |",
        "|---|---|---|---|---|",
    ]
    for name in GROUPS:
        cells = [f"{now[file][name][0]} | {now[file][name][1]}" for file in marked]
        bold = "**" if name in (EVERYTHING_LOOKED_FOR, EVERY_IDENTIFIER) else ""
        lines.append(f"| {bold}{name}{bold} | {' | '.join(cells)} |")
    lines += [
        "",
        "- **A card with a wrong check digit is not a card.** Many made-up numbers in the records",
        "  fail the check that every real card number passes, and are left alone on purpose. They",
        "  are listed apart and are not part of what it looks for.",
        *_item(
            "**Most identifiers are not looked for.** The last row also counts, for example, "
            f"{', '.join(f'`{name}`' for name in missed_kinds[:8])}. BOOM STACK has no patterns "
            "for them, and nearly all of them are sent."
        ),
        "",
        "## False alarms in real prompts",
        "",
        f"{prompts['flagged']} of {total} real prompts to ChatGPT were flagged. An AI assistant",
        "read them and judged each one; no person has checked that yet.",
        "",
        *_item(
            f"{len(judged) - len(wrong)} hold what the finding says, such as a password in code or "
            f"a phone number in a CV. {public} of them only hold public contact details of a "
            "business or an author."
        ),
        *_item(
            f"{len(wrong)} are false alarms: {'; '.join(wrong)}. That is {len(wrong) / total:.1%} "
            f"of all prompts, and at most {most:.1%} with the margin of error."
        ),
        "",
        "The authors of the dataset had already replaced most personal data in these prompts. So",
        "they show how rare false alarms are, but not how often people send personal data, nor how",
        "much of it is missed.",
        "",
        "## What the first measurement led to",
        "",
        "The first measurement found that three of four phone numbers and most passwords were",
        "sent.",
        "The patterns were then extended, twice, from records that are not in the result above:",
        "the train split of Nemotron-PII, the validation split of Gretel and other real prompts.",
        "",
        "| Test records | Before | After the first round | Now |",
        "|---|---|---|---|",
    ]
    for file, title in zip(marked, ("Nemotron-PII", "Gretel"), strict=True):
        cells = [scored[file][EVERYTHING_LOOKED_FOR][1] for scored in (first, second, now)]
        lines.append(f"| {title}, everything it looks for | {' | '.join(cells)} |")
    cells = [str(scored["wildchat-last"]["flagged"]) for scored in (first, second, now)]
    lines.append(f"| Real prompts flagged, of {prompts['prompts']} | {' | '.join(cells)} |")
    lines += [
        "",
        "The test records were scored three times. The second round was started because of the",
        "score of Gretel after the first. Of its test records only totals were known, and none was",
        "read. The flagged test prompts were read after the first round, to judge them, and no",
        "pattern was changed because of them.",
        "",
        "They were scored once more after a security review, which found that an address or a",
        "value in brackets was never taken for a password. That fix changed one test record.",
        "",
        "What was added:",
        "",
        "- **Phone numbers** in the American form, with an extension, and in any form after a word",
        "  such as `phone` or `reach us at`.",
        "- **Passwords, PINs and API keys named by the text around them**, such as",
        "  `**Password:** ...`, a table row, or `the password for the network is ...`.",
        "- **Social security numbers** with a wrong prefix or without hyphens after their name,",
        "  and the Canadian and British numbers.",
        "- **Diners Club cards** and **email addresses with accented letters**.",
        "",
        "## Data",
        "",
        "| Dataset | Licence | Used for the patterns | Used for the result |",
        "|---|---|---|---|",
    ]
    counts = Counter(row["file"] for row in rows)
    for dataset, licence, what in (
        ("nvidia/Nemotron-PII", "CC BY 4.0", "made-up records"),
        ("gretelai/gretel-pii-masking-en-v1", "Apache 2.0", "made-up records"),
        ("allenai/WildChat-1M", "ODC-BY", "real prompts"),
    ):
        halves = {
            half: sum(counts[f] for f, s in SOURCES.items() if s[0] == dataset and s[3] == half)
            for half in ("calibration", "test")
        }
        lines.append(
            f"| [{dataset}](https://huggingface.co/datasets/{dataset}) | {licence} "
            f"| {halves['calibration']} {what} | {halves['test']} {what} |"
        )
    lines += [
        "",
        "Of a record that exists in two versions only one was used, and of the real prompts only",
        "the first of each internet address. The prompts for the result are from the last file of",
        "the dataset, those for the patterns from the first. No text is in this repository, only",
        "ids, kinds and counts.",
        "",
        "## Limits",
        "",
        "- **The records are made up**, by language models, and in English. Values in them often",
        "  have their name beside them. Real text will be less tidy, so expect less.",
        "- Nemotron-PII and Gretel come from teams that now belong to one company, so they are not",
        "  fully independent.",
        "- The records mark some values wrongly, such as the words `Temporary Password` as a",
        "  password. These count as misses here.",
        "- Aadhaar, PAN, IBAN, private keys and text marked confidential are not in these records",
        "  and were not measured.",
        "- Only the text of single prompts was measured, not files, tools or long chats.",
        "",
    ]
    return "\n".join(lines)


def write() -> None:
    earlier = json.loads(EARLIER.read_text("utf-8"))
    judged = json.loads(JUDGED.read_text("utf-8"))
    OUTPUT.write_bytes(render(_results(), earlier, judged, _git_commit(OUTPUT)).encode())
    print(f"wrote {OUTPUT}")
