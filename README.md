# BOOM STACK

A prototype pre-execution inspection tool for npm and PyPI package installs,
with a planned direction toward detecting unauthorized AI API usage ("shadow
AI").

The current MVP provides a CLI that fetches package metadata from the npm or
PyPI registry before an install. It logs each interception as JSON Lines to
`~/.boomstack/events.log`. **Risk scoring and blocking are not implemented**:
the current tool allows installs after inspection when `--execute` is given.
AI audit and plugin commands are placeholders.

## Requirements

- Python 3.9 or later
- Node.js/npm only if you want to execute npm installs with `--execute`
- Network access to the npm and PyPI registries to fetch package metadata

## Install

```bash
git clone https://github.com/spongebob2005/boom-stack.git
cd boom-stack
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

On Windows PowerShell, activate the virtual environment with:

```powershell
.venv\Scripts\Activate.ps1
```

## Usage

Package inspection is a dry run by default: it fetches and logs registry
metadata but does not install the package.

```bash
boomstack install npm left-pad
boomstack install pip requests
```

To run the installer after inspection, pass `--execute`:

```bash
boomstack install npm left-pad --execute
boomstack install pip requests --execute
```

The AI audit and plugin commands currently report placeholder/stub behavior:

```bash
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

## Project status and roadmap

- [x] **Step 1 — CLI skeleton.** `boomstack install npm/pip`, `ai audit`,
      `plugin add/list` all exist as real commands.
- [x] **Step 2 — Pass-through interception.** Install requests are captured;
      registry metadata is fetched and logged before an optional install.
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

## Project information

Student project — Group 3, B.E. Information Technology, APCOER Pune. No
software license is currently specified; contact the project maintainers
before reusing or redistributing this code.
