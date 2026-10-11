# BOOM STACK

**Stop it before it runs.** A unified pre-execution security gate for
software package installs (npm/pip) and unauthorized outbound AI API calls
("shadow AI").

Tools like Snyk and Dependabot report a bad package *after* it's already on
your machine. BOOM STACK sits in front of the install: it fetches the
package's registry metadata, scores it, and blocks it with a reason
before a single byte is installed.

<p align="center">
  <img src="https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&amp;logoColor=white" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/version-0.1.0-0B1220" alt="Version 0.1.0">
  <img src="https://img.shields.io/badge/status-prototype-FF5A1F" alt="Status: prototype">
  <img src="https://img.shields.io/badge/CLI-Click-4B5563" alt="CLI built with Click">
  <a href="https://www.npmjs.com/"><img src="https://img.shields.io/badge/npm-supported-CB3837?logo=npm&amp;logoColor=white" alt="npm supported"></a>
  <a href="https://pypi.org/"><img src="https://img.shields.io/badge/PyPI-supported-3775A9?logo=pypi&amp;logoColor=white" alt="PyPI supported"></a>
  <a href="https://github.com/spongebob2005/BOOM-STACK/commits/main"><img src="https://img.shields.io/github/last-commit/spongebob2005/BOOM-STACK?color=2EE6C5" alt="Last commit"></a>
</p>

## Contents

- [Tutorial](#tutorial)
- [Setup](#setup)
- [Demo](#demo)
- [Command reference](#command-reference)
- [Project layout](#project-layout)
- [Build order](#build-order-whats-done-whats-next)

## Tutorial

This walks you through BOOM STACK in about five minutes. Every output
below is what the CLI prints today.

![BOOM STACK demo in the terminal](assets/boom-stack-walkthrough.gif)

### 1. Install the CLI

```bash
git clone https://github.com/spongebob2005/BOOM-STACK.git
cd BOOM-STACK
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
boomstack --help
```

### 2. Check a real package (dry run)

By default nothing is installed. BOOM STACK only fetches the package's
metadata from the registry and decides.

```bash
boomstack install npm express
```

```text
[boomstack] intercepted: npm install express
  name            : express
  ecosystem       : npm
  latest_version  : 5.3.0
  num_versions    : 290
  maintainers     : wesleytodd, jonchurch, ctcpip, ulisesgascon, sheplu
  has_install_scr : False
  first_published : 2010-12-29T19:38:25.450Z
[boomstack] ✓ ALLOW — matches a known popular package exactly
[boomstack] dry-run only. Re-run with --execute to actually install.
```

Your version and maintainer numbers may differ; they come live from the
registry.

### 3. Catch a typosquat

`expres` (missing an "s") is a real package on npm. It's exactly the kind
of name a mistyped install would pull in.

```bash
boomstack install npm expres
```

```text
[boomstack] intercepted: npm install expres
  ...
[boomstack] ⛔ BLOCK — name is only 1 edit(s) away from popular package 'express'
[boomstack] install stopped. Re-run with --force if this is a false positive.
```

The command exits with code `1`, so a CI pipeline stops here too.

### 4. Override a false positive

If you're sure the package is what you want, `--force` overrides the block:

```bash
boomstack install npm expres --force
```

```text
[boomstack] ⛔ BLOCK — name is only 1 edit(s) away from popular package 'express'
[boomstack] --force passed, overriding block.
[boomstack] dry-run only. Re-run with --execute to actually install.
```

### 5. Actually install

Add `--execute` to run the real installer after BOOM STACK allows the
package:

```bash
boomstack install npm express --execute   # runs: npm install express
boomstack install pip requests --execute  # runs: pip install requests
```

### 6. Read the audit log

Every interception and every decision is appended to
`~/.boomstack/events.log` as JSON Lines, one event per line:

```bash
tail -n 2 ~/.boomstack/events.log
```

```json
{"action": "score", "ecosystem": "npm", "package": "expres", "verdict": "block", "reason": "name is only 1 edit(s) away from popular package 'express'", "closest_match": "express", "distance": 1, "timestamp": "..."}
```

### Known limitation (worth knowing before you demo)

The current scorer is a hard-coded first version (Step 3). It blocks any
name within 2 edits of a popular package, so short, unrelated names can
trip it: `black` (the Python formatter) is flagged as close to `flask`.
Use `--force` for now. Replacing this with a dataset-backed scorer is
Steps 4–6 below.

## Setup

Requires Python 3.9+. `npm` is only needed if you use `--execute` with npm
packages.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Demo

[Watch the demo on GitHub](https://github.com/user-attachments/assets/e453cebf-629d-4561-9b2d-ba827285586c)

[Watch the local demo video](<assets/BOOM STACK.mp4>)

[![BOOM STACK demo video](assets/boom-stack-walkthrough.gif)](<assets/BOOM STACK.mp4>)

A 97-second walkthrough: the problem, how the gate works, the CLI blocking
a typosquat live, and what's next.

## Command reference

| Command | What it does |
|---|---|
| `boomstack install npm <package>` | Fetch npm metadata, score it, allow or block (dry run) |
| `boomstack install pip <package>` | Same for PyPI |
| `... --execute` | Run the real `npm install` / `pip install` after an allow |
| `... --force` | Proceed even if the scorer blocks |
| `boomstack ai audit <logfile>` | Shadow-AI log audit (stub, Step 4 of the AI lane) |
| `boomstack plugin list` / `plugin add <name>` | Plugin manager (stub, Step 5) |

## Project layout

```text
.
├── assets/
│   ├── BOOM STACK LOGO.png
│   ├── BOOM STACK.mp4
│   └── boom-stack-walkthrough.gif
├── pyproject.toml
├── README.md
└── src/
    └── boomstack/
        ├── cli.py
        ├── interceptor.py
        ├── registry.py
        └── scorer.py
```

## Build order (what's done, what's next)

- [x] **Step 1: CLI skeleton.** `boomstack install npm/pip`, `ai audit`,
      `plugin add/list` all exist as real commands.
- [x] **Step 2: Pass-through interception.** Every install request is
      captured and its registry metadata fetched and logged before the
      real installer runs.
- [x] **Step 3: One scorer, hard-coded.** Typosquat distance against a
      list of popular packages turns each install into a real allow/block
      decision, with `--force` to override.
- [ ] **Step 4: Pull a labeled dataset.** Backstabber's Knife Collection or
      the npm/PyPI advisory databases, so the scorer can be measured.
- [ ] **Step 5: Generalize into the plugin interface.** Extract a
      `RiskScorer` base class from the Step 3 scorer; wire up
      `boomstack plugin add/list` for real.
- [ ] **Step 6: Measure.** Detection rate, false-positive rate and
      install-time latency overhead against the Step 4 dataset.

## License

Student project: Group 3, B.E. Information Technology, APCOER Pune.
