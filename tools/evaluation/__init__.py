"""Measure the package scanner on labelled real packages, malicious and harmless.

Malicious packages are only ever read. Their encrypted archives are kept outside the repository, are
opened in memory, and only inside a sandbox without network access. Nothing is installed or run.

From the repository root, on Linux with bubblewrap::

    python -m tools.evaluation select    # choose the packages; writes evaluation/selection.json
    python -m tools.evaluation fetch     # download them to ~/.cache/boomstack-evaluation
    python -m tools.evaluation scan      # scan them in the sandbox; writes evaluation/results.jsonl
    python -m tools.evaluation report    # write docs/evaluation.md
"""

from pathlib import Path

SELECTION = Path("evaluation/selection.json")
RESULTS = Path("evaluation/results.jsonl")
# Score and completeness of each package in the first scan, before anything was learned from it.
FIRST_SCORES = Path("evaluation/first-scores.json")
CACHE = Path.home() / ".cache" / "boomstack-evaluation"
