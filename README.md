<p align="center">
  <img src="assets/BOOM%20STACK%20LOGO.png" alt="BOOM STACK" width="620">
</p>

<h1 align="center">BOOM STACK</h1>

<p align="center">
  <strong>Inspect packages before they reach your environment.</strong><br>
  A Python CLI prototype for inspecting npm and PyPI package metadata.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&amp;logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/version-0.1.0-0B1220" alt="Version 0.1.0">
  <img src="https://img.shields.io/badge/status-prototype-FF5A1F" alt="Status: prototype">
  <img src="https://img.shields.io/badge/CLI-Click-4B5563" alt="CLI built with Click">
  <a href="https://www.npmjs.com/"><img src="https://img.shields.io/badge/npm-supported-CB3837?logo=npm&amp;logoColor=white" alt="npm supported"></a>
  <a href="https://pypi.org/"><img src="https://img.shields.io/badge/PyPI-supported-3775A9?logo=pypi&amp;logoColor=white" alt="PyPI supported"></a>
  <a href="https://github.com/spongebob2005/BOOM-STACK/commits/main"><img src="https://img.shields.io/github/last-commit/spongebob2005/BOOM-STACK?color=2EE6C5" alt="Last commit"></a>
</p>

## Demo

https://github.com/user-attachments/assets/e453cebf-629d-4561-9b2d-ba827285586c

## What it does today

BOOM STACK provides a command-line entry point for package inspection:

1. Intercept a requested npm or PyPI package.
2. Fetch its metadata from the relevant public registry.
3. Print a summary and append the inspection event to a local JSON Lines log.
4. Stop by default; optionally invoke the package manager with `--execute`.

**Important:** there is no risk engine yet. A successful metadata lookup is
allowed by default, including when `--execute` is used. BOOM STACK does not
currently detect malicious packages or prevent their installation.

| Capability | Status |
| --- | --- |
| npm and PyPI package metadata lookup | Available |
| Local inspection event log | Available |
| Dry-run by default | Available |
| Optional npm / pip install execution | Available |
| Package risk scoring and allow/block decisions | Planned |
| Shadow AI audit and scorer plugins | Placeholder commands |

## Tutorial

Follow these steps to install the CLI and inspect a package without installing
it.

### 1. Set up the project

Requires Python 3.11 or later.

```bash
git clone https://github.com/spongebob2005/BOOM-STACK.git
cd BOOM-STACK
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

On Windows PowerShell, activate the environment with:

```powershell
.venv\Scripts\Activate.ps1
```

### 2. Inspect a package

The default behavior is a dry run. BOOM STACK requests registry metadata and
does not run `npm install` or `pip install`.

```bash
boomstack install npm express
boomstack install pip requests
```

Check the available commands and options:

```bash
boomstack --help
boomstack install --help
```

### 3. Review the inspection log

Inspection events are appended to `~/.boomstack/events.log` as JSON Lines:

```bash
tail -n 5 ~/.boomstack/events.log
```

Each line is a separate JSON event. The log is local to the current user's
home directory.

Every `boomstack scan` appends one event (schema `boomstack.audit/v2`), including
runs that stop with an error. An event records the package identity and hashes,
plugin statuses, which signals fired and where, the risk score, the policy
decision and the exit code. It never records code excerpts, explanations, error
messages or environment variables. The report shows the event id, so a report
and its log line can be matched. Lines written by older versions have no
`schema` field.

### 4. Run the package manager (optional)

`--execute` invokes the real package manager after the metadata lookup:

```bash
boomstack install npm express --execute
boomstack install pip requests --execute
```

Use this option only when you intend to install the package. Since risk scoring
is not implemented, BOOM STACK currently allows successful lookups by default.
The npm executable is required for npm installs; pip is invoked through the
active Python interpreter.

## Commands

| Command | Behavior |
| --- | --- |
| `boomstack scan <name[@version]> \| <./file.tgz>` | Download and analyse a package without installing it; prints Allow, Warn or Block (exit 0, 3 or 4) |
| `boomstack scan ... --json` / `--json-out FILE` | Emit the `boomstack.report/v1` JSON report ([contract](docs/report-v1.md), [sample](samples/report-v1.sample.json)) |
| `boomstack scan ... --ci` | CI mode (also when `CI=true`): a Warn is decided by the policy, Block by default |
| `boomstack install npm <package>` | Fetch and display npm metadata; dry-run by default |
| `boomstack install pip <package>` | Fetch and display PyPI metadata; dry-run by default |
| `boomstack install <ecosystem> <package> --execute` | Run the matching package manager after lookup |
| `boomstack ai audit <logfile>` | Placeholder for future Shadow AI log analysis |
| `boomstack plugin list` | Placeholder for future scorer plugin support |
| `boomstack plugin add <name>` | Placeholder for future scorer plugin support |

## Project layout

```text
.
├── assets/
│   ├── BOOM STACK LOGO.png
│   ├── BOOM STACK.mp4
│   ├── BOOM_STACK_The_Gatekeeper.mp4
│   ├── BOOM_STACK_teaser.mp4
│   └── boom-stack-walkthrough.gif
├── pyproject.toml
└── src/
    └── boomstack/
        ├── cli.py          # Click command definitions
        ├── interceptor.py  # Metadata inspection, logging, optional install
        └── registry.py     # npm and PyPI metadata clients
```

## Roadmap

- [x] Add the CLI commands for npm and PyPI package inspection.
- [x] Fetch registry metadata and record inspection events.
- [ ] Implement package risk scoring and installation decisions.
- [ ] Build Shadow AI log analysis.
- [ ] Add a plugin interface for risk scorers.
- [ ] Evaluate detection quality, false positives, and latency.

## About

Student project by Group 3, B.E. Information Technology, APCOER Pune.

No software license is currently specified. Contact the project maintainers
before reusing or redistributing this code.
