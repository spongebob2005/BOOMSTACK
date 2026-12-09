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

BOOM STACK is a pre-install security gate for npm packages:

1. Resolve the requested package to an exact version and download its tarball.
2. Verify the tarball against the registry's integrity hash and read it in memory,
   without running any of its code.
3. Extract features (install scripts, code behaviour, obfuscation, metadata) and
   run the built-in plugins.
4. Combine the findings into a risk score and apply the policy: Allow, Warn or Block.
5. Append an audit event, and only for `install npm --execute` after an Allow (or a
   confirmed Warn), install that exact version with install scripts disabled.

**Important:** the risk weights and thresholds are placeholders that have not been
calibrated on labelled data, and only the requested package is scanned, not its
dependencies. Treat a decision as a strong hint, not a guarantee.

| Capability | Status |
| --- | --- |
| npm package scan with Allow / Warn / Block | Available |
| Install gate for npm (scripts disabled, lockfile check) | Available |
| Local audit log | Available |
| PyPI | Metadata only; pip installs are not gated |
| Dependency (transitive) scanning | Planned |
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

### 2. Scan a package

`scan` downloads and analyses a package and never installs it:

```bash
boomstack scan express
boomstack scan express@5.2.1 --json
```

`install npm` without `--execute` scans the package and shows the exact npm
command it would run, without running it:

```bash
boomstack install npm express@5.2.1
```

`install pip` only shows PyPI metadata; pip installs are not gated yet:

```bash
boomstack install pip requests
```

Check the available commands and options:

```bash
boomstack --help
boomstack install --help
```

### 3. Review the audit log

Audit events are appended to `~/.boomstack/events.log` as JSON Lines:

```bash
tail -n 5 ~/.boomstack/events.log
```

Each line is a separate JSON event. The log is local to the current user's
home directory.

Every `scan` and `install npm` appends one event (schema `boomstack.audit/v2`), including
runs that stop with an error. An event records the package identity and hashes,
plugin statuses, which signals fired and where, the risk score, the policy
decision and the exit code. It never records code excerpts, explanations, error
messages or environment variables. The report shows the event id, so a report
and its log line can be matched. Lines written by older versions have no
`schema` field.

### 4. Install through the gate

Run this inside a project folder (one with a `package.json`, for example after
`npm init -y`):

```bash
boomstack install npm express@5.2.1 --execute
```

BOOM STACK scans the package first. It installs only after an Allow, or after a
Warn that you confirm at the `Install anyway? [y/N]` prompt (`--yes-warn`
confirms without asking; in CI the policy decides). It then runs exactly
`npm install express@5.2.1 --ignore-scripts --save-exact --no-audit --no-fund
--registry=<scanned registry>`, with `npm_config_ignore_scripts=true` set as
well, and checks that `package-lock.json` records the version and integrity
that were scanned. The package's dependencies are installed without being
scanned (their install scripts do not run either); the report counts them.

## Commands

| Command | Behavior |
| --- | --- |
| `boomstack scan <name[@version]> \| <./file.tgz>` | Download and analyse a package without installing it; prints Allow, Warn or Block (exit 0, 3 or 4) |
| `boomstack scan ... --json` / `--json-out FILE` | Emit the `boomstack.report/v1` JSON report ([contract](docs/report-v1.md), [sample](samples/report-v1.sample.json)) |
| `boomstack scan ... --ci` | CI mode (also when `CI=true`): a Warn is decided by the policy, Block by default |
| `boomstack install npm <name[@version]>` | Scan, then show the npm command an install would run (dry run) |
| `boomstack install npm ... --execute` | Scan, then install that exact version with scripts disabled if the policy allows it (exit 5 if npm fails or the lockfile does not match the scan) |
| `boomstack install pip <name>` | Show PyPI metadata only; nothing is installed |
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
        ├── scan.py         # One scan, from the typed target to a decision
        ├── report.py       # report/v1 JSON and the terminal view
        ├── audit.py        # Audit log events
        ├── installer.py    # npm install gate (scripts disabled, lockfile check)
        ├── acquisition/    # Registry resolution, download, integrity, archive reading
        ├── features/       # Feature extraction from install scripts and code
        ├── plugins/        # Built-in detection plugins
        ├── risk/           # Rules and risk score
        ├── policy/         # Policy engine and default policy
        └── ecosystems/     # npm spec parsing and registry, PyPI metadata
```

## Roadmap

- [x] Add the CLI commands for npm and PyPI package inspection.
- [x] Fetch registry metadata and record audit events.
- [x] Score npm packages and gate their installation (Allow / Warn / Block).
- [ ] Scan transitive dependencies before installing them.
- [ ] Build Shadow AI log analysis.
- [ ] Add a plugin interface for risk scorers.
- [ ] Evaluate detection quality, false positives, and latency.

## About

Student project by Group 3, B.E. Information Technology, APCOER Pune.

No software license is currently specified. Contact the project maintainers
before reusing or redistributing this code.
