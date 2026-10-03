# BOOM STACK

A unified pre-execution risk gate for software package installs (npm/pip)
and unauthorized outbound AI API calls ("shadow AI").

This is the **Step 1 + 2 MVP**: a real CLI that intercepts an install
request and pulls live metadata from the npm/PyPI registries *before*
anything gets installed. There is no scoring or blocking yet — that's
Step 3. Every interception is logged to `~/.boomstack/events.log` as
JSON Lines so the risk engine and dashboard (later steps) can read the
same log without extra plumbing.

## Setup

```bash
git clone <your-repo-url>
cd boomstack
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Usage

```bash
# dry run — fetches + logs metadata, does NOT install anything
boomstack install npm left-pad
boomstack install pip requests

# actually install after interception
boomstack install npm left-pad --execute

# stubs for later steps (will tell you which step builds them)
boomstack ai audit some-proxy.log
boomstack plugin list
boomstack plugin add typosquat-detector
```

## Project layout

```
boomstack/
├── pyproject.toml
├── README.md
└── src/boomstack/
    ├── cli.py          # Step 1 — command definitions (Click)
    ├── interceptor.py  # Step 2 — pass-through interception + logging
    └── registry.py     # npm / PyPI metadata fetchers
```

## Build order (what's done, what's next)

- [x] **Step 1 — CLI skeleton.** `boomstack install npm/pip`, `ai audit`,
      `plugin add/list` all exist as real commands.
- [x] **Step 2 — Pass-through interception.** Every install request is
      captured, its registry metadata fetched and logged, before the real
      installer runs.
- [ ] **Step 3 — One scorer, hard-coded.** Add a typosquat-distance check
      directly in `interceptor.py` and turn "allowing by default" into a
      real allow/block decision. Suggested next file: `scorer.py`.
- [ ] **Step 4 — Pull a labeled dataset.** Backstabber's Knife Collection
      or the npm/PyPI advisory DB, so Step 3's scorer has something to be
      measured against.
- [ ] **Step 5 — Generalize into the plugin interface.** Extract a
      `RiskScorer` base class from the Step 3 scorer; wire up
      `boomstack plugin add/list` for real.
- [ ] **Step 6 — Measure.** Detection rate / false-positive rate / latency
      overhead against the Step 4 dataset.

## License

Student project — Group 3, B.E. Information Technology, APCOER Pune.
