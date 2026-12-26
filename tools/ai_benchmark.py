"""Measure the AI checks on handmade calls; write docs/ai-benchmark.md.

Like the package benchmark, this is not an evaluation. The prompts were written by the people who
wrote the patterns, so the counts say that the patterns do what they were written to do, and
nothing about real prompts. The set includes known gaps on purpose. Usage, from the repository
root (no network is used)::

    python -m tools.ai_benchmark
"""

from __future__ import annotations

import argparse
import http.client
import json
import platform
import statistics
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import Path
from unittest import mock

from tools.benchmark import _git_commit

from boomstack import __version__
from boomstack.shadow_ai.gateway import Gateway
from boomstack.shadow_ai.guard import check_call
from boomstack.shadow_ai.policy import DEFAULT_RESOURCE, AiPolicy, load_ai_policy
from tests.fixtures.ai_calls import EMAIL, HARMLESS, SENSITIVE, Sample
from tests.fixtures.fake_ai import FakeAi

OUTPUT = Path("docs/ai-benchmark.md")
DEFAULT_RUNS = 30
SIZES_KB = (1, 10, 100, 1000)
_PROSE = "The committee met on Tuesday and discussed the timetable for the new library wing. "


def _call(text: str) -> dict:
    return {"model": "m", "messages": [{"role": "user", "content": text}]}


def _policy(folder: Path, api: str = "http://127.0.0.1:9") -> AiPolicy:
    """The built-in policy with one approved service, so that only the content is judged."""
    text = _default_policy().replace("approved = []", 'approved = ["fake"]', 1)
    text += f'\n[[service]]\nid = "fake"\nname = "Fake"\napi = "{api}"\nformat = "openai"\n'
    path = folder / "ai_policy.toml"
    path.write_text(text, encoding="utf-8")
    return load_ai_policy(path)


def _default_policy() -> str:
    return files("boomstack").joinpath(DEFAULT_RESOURCE).read_text("utf-8")


def leaked(sample: Sample, policy: AiPolicy) -> list[str]:
    """The sensitive values of a sample that a service would still receive."""
    verdict = check_call(_call(sample.text), policy.services[0], policy)
    if verdict.body is None:
        return []
    sent = verdict.body["messages"][0]["content"]
    return [value for value in sample.sensitive if value in sent]


def _times(action: Callable[[], object], runs: int) -> list[float]:
    times = []
    for _ in range(runs):
        started = time.perf_counter()
        action()
        times.append((time.perf_counter() - started) * 1000)
    return times


def check_times(policy: AiPolicy, runs: int) -> list[tuple[str, list[float]]]:
    rows = []
    for size in SIZES_KB:
        text = (_PROSE * (size * 1024 // len(_PROSE) + 1))[: size * 1024]
        few = max(3, runs // 6) if size >= 1000 else runs
        for name, body in (("harmless", text), ("one email address", f"{text} {EMAIL}")):
            call = _call(body)
            times = _times(lambda c=call: check_call(c, policy.services[0], policy), few)
            rows.append((f"{size} KB, {name}", times))
    return rows


def gateway_times(folder: Path, runs: int) -> tuple[list[float], list[float]]:
    """Round trips to a service on this machine, straight and through the gateway."""
    data = json.dumps(_call(f"{_PROSE * 12} {EMAIL}"))

    def post(port: int, path: str) -> None:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        connection.request("POST", path, data)
        if connection.getresponse().read() == b"":
            raise RuntimeError("empty answer")
        connection.close()

    log = folder / "events.log"
    with FakeAi() as fake, mock.patch("boomstack.audit.default_log_path", lambda: log):
        fake.answer = {"choices": [{"message": {"content": "Sent to [EMAIL_1]."}}]}
        gateway = Gateway(_policy(folder, fake.url), 0)
        gateway.daemon_threads = False
        threading.Thread(target=gateway.serve_forever, args=(0.02,), daemon=True).start()
        try:
            direct = _times(lambda: post(fake.server_address[1], "/v1/chat/completions"), runs)
            guarded = _times(lambda: post(gateway.port, "/fake/v1/chat/completions"), runs)
        finally:
            gateway.shutdown()
            gateway.server_close()
    return direct, guarded


def _spread(times: Sequence[float]) -> str:
    return f"{statistics.median(times):.1f} ({min(times):.1f}-{max(times):.1f})"


def render(runs: int, now: datetime, commit: str) -> str:
    with tempfile.TemporaryDirectory(prefix="boomstack-ai-benchmark-") as name:
        folder = Path(name)
        policy = _policy(folder)
        missed = [(s, values) for s in SENSITIVE if (values := leaked(s, policy))]
        alarms = [
            (s, sorted(v.counts))
            for s in HARMLESS
            if (v := check_call(_call(s.text), policy.services[0], policy)).level != "trusted"
        ]
        timed = check_times(policy, runs)
        direct, guarded = gateway_times(folder, runs)
    total = sum(len(s.sensitive) for s in SENSITIVE)
    lost = sum(len(values) for _, values in missed)
    lines = [
        "# AI gateway benchmark",
        "",
        f"> **Handmade prompts, not an evaluation.** The {len(SENSITIVE) + len(HARMLESS)} prompts",
        "> were written by the people who wrote the patterns. The counts show that the patterns do",
        "> what they were written to do. They are not a detection rate or a false-positive rate",
        "> for real prompts.",
        "",
        "Generated by `python -m tools.ai_benchmark`; every number below was measured by that run.",
        "",
        f"- Date: {now.strftime('%Y-%m-%d %H:%M')} UTC",
        f"- BoomStack {__version__}, commit {commit}, policy {policy.version} with the test",
        "  service approved, so that only the content of a call is judged",
        f"- Python {platform.python_version()} on {platform.platform()}",
        "",
        "## Sensitive values that would still be sent",
        "",
        f"{lost} of {total} values, in {len(missed)} of {len(SENSITIVE)} prompts:",
        "",
        *(f"- `{s.id}`: {', '.join(values)}" for s, values in missed),
        "",
        "These gaps are known and are in the set on purpose: names, postal addresses, addresses",
        "spelled out in words, and passwords that are ordinary words in a sentence have no shape",
        "that a pattern can recognise.",
        "",
        "## False alarms",
        "",
        f"{len(alarms)} of {len(HARMLESS)} harmless prompts were not rated trusted.",
        *(f"- `{s.id}`: {', '.join(signals)}" for s, signals in alarms),
        "",
        "## Added delay",
        "",
        "Median milliseconds, with the fastest and slowest beside it.",
        "",
        "| Checking and guarding one call | ms |",
        "|---|---|",
        *(f"| {what} | {_spread(times)} |" for what, times in timed),
        "",
        "| Round trip to a service on the same machine, 1 KB prompt | ms |",
        "|---|---|",
        f"| straight | {_spread(direct)} |",
        f"| through the gateway | {_spread(guarded)} |",
        "",
        "A real service also needs a new encrypted connection for each call from the gateway,",
        "which is not measured here.",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS, help="timed runs per row")
    parser.add_argument("--out", type=Path, default=OUTPUT, help="Markdown file to write")
    args = parser.parse_args(argv)
    if args.runs < 1:
        parser.error("--runs must be at least 1")
    text = render(args.runs, datetime.now(UTC), _git_commit(args.out))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(text.encode("utf-8"))  # LF on every OS
    print(text)
    print(f"wrote {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
