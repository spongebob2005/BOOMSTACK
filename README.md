<p align="center">
  <img src="BOOM%20STACK%20Logo-png/Lockup%20on%20dark.png" alt="BOOM STACK — pre-execution security gate" width="760">
</p>

<h1 align="center">BOOM STACK</h1>

<p align="center">
  <strong>Inspect packages before they reach your environment.</strong><br>
  A prototype pre-execution risk gate for npm and PyPI.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/status-prototype-f97316?style=flat-square" alt="Project status: prototype">
  <img src="https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.9 or later">
  <img src="https://img.shields.io/badge/registries-npm%20%2B%20PyPI-0f9d78?style=flat-square" alt="Supports npm and PyPI metadata">
  <img src="https://img.shields.io/badge/interface-CLI-334155?style=flat-square" alt="Command-line interface">
</p>

<p align="center">
  <a href="#what-it-does">Overview</a> ·
  <a href="#get-started">Get started</a> ·
  <a href="#use-the-cli">CLI</a> ·
  <a href="#roadmap">Roadmap</a>
</p>

---

## What it does

BOOM STACK intercepts package install requests, fetches package metadata from
the npm or PyPI registry, and records the inspection as a JSON Lines event.
It is an **inspection prototype**, not a malware detector: risk scoring and
install blocking are not implemented, and the AI audit and plugin commands are
placeholders.

| Capability | Current status |
| --- | --- |
| Inspect npm and PyPI package metadata | Available |
| Record inspections to `~/.boomstack/events.log` | Available |
| Run the underlying install after inspection | Opt-in with `--execute` |
| Risk scoring and allow/block decisions | Planned |
| Shadow AI audit and scorer plugins | Placeholders |

## Get started

### Prerequisites

- Python 3.9 or later
- Network access to the npm and PyPI registries
- Node.js/npm only when executing an npm install with `--execute`

### Install

```bash
git clone https://github.com/spongebob2005/boom-stack.git
cd boom-stack
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

On Windows PowerShell, activate with:

```powershell
.venv\Scripts\Activate.ps1
```

## Use the CLI

An inspection is a dry run by default. It fetches and displays registry
metadata, then appends an event to `~/.boomstack/events.log`; it does **not**
install the package.

```bash
boomstack install npm left-pad
boomstack install pip requests
```

To run the corresponding package-manager install after inspection, explicitly
pass `--execute`:

```bash
boomstack install npm left-pad --execute
boomstack install pip requests --execute
```

> **Prototype notice:** There is no risk engine yet, so `--execute` proceeds
> after metadata inspection without a security verdict. Review packages
> yourself before using this option.

The following commands exist but are currently placeholders:

```bash
boomstack ai audit some-proxy.log
boomstack plugin list
boomstack plugin add typosquat-detector
```

See all commands and options with:

```bash
boomstack --help
boomstack install --help
```

## Inspection log

Events are appended as one JSON object per line to:

`~/.boomstack/events.log`

Each successful inspection includes the package metadata and a UTC timestamp.
Failed metadata lookups are also recorded with a failure status.

## How it works

1. The CLI receives an npm or PyPI package name.
2. BOOM STACK fetches package metadata from the matching public registry.
3. It prints a summary and records the event in the local log.
4. By default, it stops there. With `--execute`, it invokes npm or pip to
   install the package.

The current implementation does not score package risk, block installation,
or audit AI API usage.

## Project structure

```text
.
├── pyproject.toml
├── README.md
└── src/
    └── boomstack/
        ├── cli.py          # Click command-line interface
        ├── interceptor.py  # Package inspection, optional install, and logging
        └── registry.py     # npm and PyPI metadata fetchers
```

## Roadmap

- [x] CLI commands for package inspection, AI audit, and plugins
- [x] npm and PyPI metadata inspection with JSON Lines event logging
- [ ] Add a package risk scorer and real allow/block decisions
- [ ] Evaluate scoring against a labeled package security dataset
- [ ] Implement the plugin interface for risk scorers
- [ ] Measure detection rate, false-positive rate, and latency overhead

## About

Student project by Group 3, B.E. Information Technology, APCOER Pune.

No software license is currently specified. Contact the project maintainers
before reusing or redistributing this code.
