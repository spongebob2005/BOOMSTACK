<p align="center">
  <img src="BOOM%20STACK%20Logo-png/Lockup%20on%20dark.png" alt="BOOM STACK — pre-execution security gate" width="760">
</p>

<h1 align="center">BOOM STACK</h1>

<p align="center">
  Inspect package metadata before installation.<br>
  A prototype pre-execution risk gate for npm and PyPI packages.
</p>

---

## At a glance

BOOM STACK intercepts package install requests, fetches package metadata from
the npm or PyPI registry, and records the inspection as a JSON Lines event.
Today it is an **inspection prototype**, not a malware detector: risk scoring
and install blocking are not implemented, and the AI audit and plugin commands
are placeholders.

| Capability | Current status |
| --- | --- |
| Inspect npm and PyPI package metadata | Available |
| Record inspections to `~/.boomstack/events.log` | Available |
| Run the underlying install after inspection | Opt-in with `--execute` |
| Risk scoring and allow/block decisions | Planned |
| Shadow AI audit and scorer plugins | Placeholders |

## Get started

### Requirements

- Python 3.9 or later
- Network access to the npm and PyPI registries
- Node.js/npm only when executing an npm install with `--execute`

### Install from source

```bash
git clone https://github.com/spongebob2005/boom-stack.git
cd boom-stack
python3 -m venv .venv
```

Activate the environment and install BOOM STACK:

```bash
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

```text
~/.boomstack/events.log
```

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

## Project

Student project by Group 3, B.E. Information Technology, APCOER Pune.

No software license is currently specified. Contact the project maintainers
before reusing or redistributing this code.
