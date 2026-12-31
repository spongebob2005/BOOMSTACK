<p align="center">
  <img src="assets/BOOM%20STACK%20LOGO.png" alt="BOOM STACK" width="620">
</p>

<h1 align="center">BOOM STACK</h1>

<p align="center">
  <strong>Inspect packages before they reach your environment.</strong><br>
  A Python CLI that scans npm and PyPI packages without running them, and installs them only if the policy allows.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&amp;logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/version-0.3.0-0B1220" alt="Version 0.3.0">
  <img src="https://img.shields.io/badge/status-prototype-FF5A1F" alt="Status: prototype">
  <img src="https://img.shields.io/badge/CLI-Click-4B5563" alt="CLI built with Click">
  <a href="https://www.npmjs.com/"><img src="https://img.shields.io/badge/npm-supported-CB3837?logo=npm&amp;logoColor=white" alt="npm supported"></a>
  <a href="https://bun.com/"><img src="https://img.shields.io/badge/Bun-supported-14151A?logo=bun&amp;logoColor=white" alt="Bun supported"></a>
  <a href="https://pypi.org/"><img src="https://img.shields.io/badge/PyPI-supported-3775A9?logo=pypi&amp;logoColor=white" alt="PyPI supported"></a>
  <a href="https://github.com/spongebob2005/BOOMSTACK/commits/main"><img src="https://img.shields.io/github/last-commit/spongebob2005/BOOMSTACK?color=2EE6C5" alt="Last commit"></a>
</p>

## Demo

https://github.com/user-attachments/assets/e453cebf-629d-4561-9b2d-ba827285586c

To run the live demo yourself from a fresh clone, follow [docs/demo.md](docs/demo.md).

## What it does today

BOOM STACK is a pre-install security gate for packages from npm and PyPI:

1. Resolve the requested package to an exact version and look that version up in
   [OSV](https://osv.dev). A version OSV lists as malicious is blocked before
   anything is downloaded; otherwise its file is downloaded.
2. Verify the file against the registry's hash and read it in memory, without
   running any of its code.
3. Extract features (what runs by itself, code behaviour, obfuscation, metadata) and
   run the built-in plugins.
4. Combine the findings into a risk score and apply the policy: Allow, Warn or Block.
5. Append an audit event, and only for `install ... --execute` after an Allow (or a
   confirmed Warn), install exactly what was scanned, with install scripts disabled.

A package brings others with it. An install scans all packages that it would add, and one that is not
allowed stops the whole install.

**Important:** in an [evaluation](docs/evaluation.md) on real packages, BoomStack warned about or
blocked 63% of the malicious test packages (95% margin: 57% to 68%), and 1.1% of the harmless ones
(0% to 2%). These results do not establish reliable detection: the risk weights and thresholds are
still set by hand. The evaluation is from 26 December 2026, before the checks for secrets, new dependencies,
build records and `RECORD` were added. `scan` looks at one package, `install` at every package that it would add. Treat a
decision as a strong hint, not a guarantee.

| Capability | Status |
| --- | --- |
| npm package scan with Allow / Warn / Block | Available; [known false alarms](docs/real-packages.md#npm) |
| Known-malicious lookup in OSV for the exact version, before download | Available; a cached answer is used when OSV cannot be reached |
| Check that the package file and its entry in the registry name the same dependencies, install scripts and commands | Available for npm and Bun; for PyPI, that a wheel has the metadata that PyPI shows |
| Check every file of a wheel against `RECORD`, the list of files that it comes with | Available; pip and PyPI do not compare the hashes. npm packages have no such list |
| Flag code that names logins, tokens, start-up files or AI assistant settings and can use the network | Available; logins in code that runs at the installation are blocked, and in Python code that runs at its import they are a warning. It goes by what the code names, not by what it sends |
| Compare a version with the one before: new dependencies, and a signed build record that is missing now | Available; the signature of a record is not checked |
| Typosquatting check against 430 popular npm names and 597 popular PyPI names | Available |
| Install gate for npm (every package scanned, scripts disabled, pinned by hash) | Available |
| Scan (`--pm bun`) and install gate for Bun, the same as for npm | Available; also reads the TypeScript and JSX files in a package, which Bun runs |
| Local audit log | Available |
| [Fixture benchmark](docs/benchmark.md) for npm, Bun and pip (decision and scan time per handmade test package) | Available; a small fixture set, not an evaluation |
| [Evaluation](docs/evaluation.md) on 2,317 real packages, malicious and harmless | Available; the thresholds in use are not calibrated yet |
| PyPI package scan (`--pm pip`) with Allow / Warn / Block | Available; [known false alarms](docs/real-packages.md#pypi) |
| Install gate for pip (every package scanned, only wheels, pinned by sha256) | Available; [some popular packages get a Warn](docs/real-packages.md#installs-with-everything-they-add) |
| Dependency (transitive) scanning | Available for installs with npm, Bun and pip |
| [Gateway that guards calls to AI services](docs/shadow-ai.md) (`ai serve`, `ai check`) | Available for OpenAI-style and Anthropic-style chat calls |
| Shadow AI audit of network logs (`ai audit`) | Available |
| [Dashboard](docs/dashboard.md) for the activity of several machines (`dashboard send`) | Available; a server of your own with Node.js and MongoDB |
| [Plugins of your own](docs/plugins.md) (`plugin add`) | Available; one Python file, run in a process of its own but not in a sandbox |

### What it does not see

- **Code is read, never run.** Most checks go by what the code names. An address, a path or a command that is
  only put together while the code runs is not found, and machine code is not analysed.
- **What is harmless and what is not can look the same.** A tool for uploads reads the same login as a thief.
  In code that somebody has to call, such things are in the report, but most of them do not lead to a warning.
- **Code that runs when a package is loaded** is only told apart from other code in Python. A JavaScript
  package that steals something as soon as it is loaded, without an install script, can be allowed.
- **A secret in one file and the network in another** are only connected in code that runs by itself.
- **Destruction is not a finding.** The checks look for stolen secrets, hidden or downloaded code and changed
  start-up files. An install script that only deletes files gets no warning for that.
- **Harmless packages can be stopped.** A few popular ones, such as `nx` and `netlify-cli`, are blocked, and
  packages with very much code get an incomplete scan. [Real packages](docs/real-packages.md) lists those that
  are known.
- **A build record counts by being there.** Its signature is not checked.

## Tutorial

Follow these steps to install the CLI, scan a package and install it through
the gate. Scanning never runs package code: the package is read in memory and
nothing from it is written to disk.

### 1. Set up the project

Requires Python 3.11 or later.

```bash
git clone https://github.com/spongebob2005/BOOMSTACK.git
cd BOOMSTACK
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

The start of a real scan of `express@5.2.1` (colours are shown in a terminal;
`--no-color` or `NO_COLOR` turns them off):

```text
BOOM STACK scan: express@5.2.1 (npm, registry, developer mode)
Integrity: sha512 verified against registry.npmjs.org
Advisory:  OSV: no advisories for express@5.2.1
Verdict:   ALLOW   rule default, policy default-0.2 (builtin)
Risk:      0.10 of 1, band low   (warn at 0.40, block at 0.75; placeholder thresholds)
           s_rule 0.00   s_plugin 0.10   s_ml disabled   (s = max(s_rule, s_plugin))
Pipeline:  interception ok > resolution ok > advisories ok > acquisition ok > integrity ok >
           features ok > plugins ok > rules ok > ml disabled > risk ok > policy ok >
           install skipped > audit ok

Findings: 3 (1 counted in the score)
  LOW      net.outbound  package/lib/application.js:19
           The code loads a network module.
           > var http = require('node:http');
```

Before downloading, `scan` asks OSV whether that exact version is a known
malicious package. If it is, the policy blocks it and nothing is downloaded.
Each answer is cached in `~/.boomstack/osv-cache/`; when OSV cannot be
reached, an answer cached in the last 7 days is used and the report says so.
With no usable answer the scan is incomplete, never reported as clean. Set
`enabled = false` under `[advisories]` in a `--config` file to turn the lookup off.

A scan stops gathering evidence after 5 minutes, downloads included, plus 5 seconds for
every MB of Python code in the package (10 minutes at most), so that neither
a slow server nor a package built to be slow to analyse can hold up a build. Code that
runs at install time is analysed first. A scan that was cut off is incomplete: the
built-in policy warns, or blocks in CI. Set `scan_timeout_s` and `python_s_per_mb` under
`[limits]` in a `--config` file to change the limit.

The registry's entry for an npm package lists all of its versions. If it is larger than the limits
(`max_packument_mb` and `max_packument_parts`), only the entry of the requested version is read. The code
is then scanned as usual, but nothing is compared with earlier versions, so the scan is incomplete.

A local tarball is scanned by its path, for example
`boomstack scan ./some-package-1.0.0.tgz`; its name and version are then only
what its own `package.json` claims, so it is not looked up in OSV.

#### Packages for Bun

Bun installs the same packages as npm, but it runs more of what is in them: TypeScript and JSX files, which
Node refuses to run in a package. With `--pm bun` these files are analysed too, and files are looked up the way
Bun does it. Type declarations (`.d.ts`) only count if something loads them. So the same package can get
another answer than with `--pm npm`.

```bash
boomstack scan express --pm bun
```

#### Python packages

`--pm pip` checks a project on PyPI, or a local wheel or source distribution:

```bash
boomstack scan requests==2.34.2 --pm pip
boomstack scan ./demo-1.0-py3-none-any.whl --pm pip
```

It looks the version up in OSV, downloads the file that pip would install, compares it with the sha256
digest from PyPI, reads it in memory without building or running anything, and checks that its metadata
names the same project and version. A new project or an unusual release history is reported.

What code can do matters most where it runs without anybody using the package, so the scan works out when
each file runs:

- **When pip builds the package:** `setup.py`, or a build backend that the package brings along, with the code
  that settings hold for the build.
- **Whenever Python starts:** `.pth` and `.start` files, `sitecustomize.py` and `usercustomize.py`.
- **When the package is imported:** the code outside functions, and the functions that this code calls.

Each of the three includes the files of the package that such code imports or runs by a constant name. Code
that hides what it does, or that downloads something and runs it, is reported wherever it is.

Some things are not analysed: compiled extension modules, and code in other languages. If a build hands
over to a tool such as CMake, Meson, Cargo or make, the report says so, and the files of that tool are only
searched for commands that download something. A name that code puts together while it runs is reported but
not followed. If a file that Python would run cannot be read, that is a finding, or the scan is incomplete,
and never a clean result.

One version often has many files, for different systems and Python versions. The scan covers the one for
the Python that runs BOOM STACK, and the report names both. To check the file for another one, give the path
of that Python or of its virtual environment with `--python`, for example `--python ./.venv`. BOOM STACK runs
that Python (3.10 or later) to ask which files fit, without loading anything installed in it. The scan follows pip's rules without options, so a
different file can be installed with `--pre`, `--no-binary`, `--platform`, a constraint, another index or
a pip configuration file, and in an environment with a Python other than the one checked. Only pypi.org is supported. Give a
name or `name==version`; ranges, extras, markers and URLs are refused.

pip builds a source distribution before installing it, which runs code of the package. What that build
produces is not checked.

#### Dry run of an install

Without `--execute`, `install` asks the package manager which packages it would add, scans each of them,
and shows the decision for all. Nothing is installed or changed.

For npm or Bun, run it in a project folder (one with a `package.json`):

```bash
boomstack install npm express@5.2.1
boomstack install bun express@5.2.1
```

For pip, activate a virtual environment first:

```bash
boomstack install pip requests==2.34.2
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
home directory; on Linux and macOS the log and its folder are readable by that
user only.

Every `scan` and `install` appends one event (schema `boomstack.audit/v2`), including
runs that stop with an error or are interrupted with Ctrl+C. An event records the package identity and hashes,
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

1. npm (7 or later) works out which packages are needed, in a copy of the project's `package.json` and
   lockfile. Nothing in the project changes yet.
2. Every package that npm would add or replace is scanned, a few at a time. The strictest decision is the
   one for all of them, and the report names the package that it comes from. Packages that are in
   `node_modules` already are listed if a new one uses them, but not scanned, and stay as they are.
   Packages that only other systems need are in the lockfile, but neither scanned nor installed here.
3. After an Allow, or a Warn that you confirm at the `Install anyway? [y/N]` prompt (`--yes-warn` confirms
   without asking; in CI the policy decides), npm installs exactly those files: it gets the lockfile that
   it planned, so it refuses a file that was exchanged since. Install scripts are disabled.
4. BOOM STACK compares `node_modules` with the plan, and the files of every new package with those that it
   scanned. If a package is missing, was not replaced or came besides, or a file is another one, the run
   fails with exit 5. If npm fails, the check fails or you press Ctrl+C, `package.json` and the lockfile are
   put back as they were.

What is refused:

- Packages from a source repository, a web address or a folder on this computer. Only the registry can say
  which file belongs to a version. Those that the project has already stay as they are.
- A lockfile with another hash than the registry has.
- A `node_modules` folder without npm's record of what it installed. npm would keep what is in there without
  checking it.
- A project with patches for its packages (`patchedDependencies`, which Bun and npm 12 apply). They change
  files after the scan.
- An install into a single workspace. In the main folder of a project with workspaces it works.
- With npm 10 or older, an install in which npm links to a package with a `prepare` script, such as a
  workspace of the project. These versions run that script although scripts are disabled, so BOOM STACK stops
  them.

Settings in an `.npmrc` are not used, neither those of the project nor your own, because they could send npm
to another registry or through somebody else's proxy. So packages of a private registry cannot be installed
this way. A proxy in your environment (`HTTPS_PROXY`) is used. npm is taken only from PATH folders outside
the project, and runs with only those folders on its PATH, so the project cannot supply its own npm or node.

If the `package.json` or the lockfile of the project names a web address for a package, npm or Bun can ask that
address while it works out the plan. What comes from there is refused and never run, but its owner sees the
request.

Some packages need their install scripts, for example to download or build a program. They are installed, but
may not work until you run those scripts yourself, for example with `npm rebuild <name>`.

#### Projects that use Bun

```bash
boomstack install bun express@5.2.1 --execute
```

This works as it does for npm, with Bun 1.2 or later and `bun.lock`. What is different:

- Bun keeps no record of what it installed, so BOOM STACK can tell which package is in a new folder only by
  comparing the files. Anything else in `node_modules` that is new fails the run with exit 5.
- The layout of `node_modules` stays as it is, also the isolated one that Bun uses for workspaces.
- Settings in a `bunfig.toml`, `.npmrc` or `.env` are not used.
- Refused as well: a project with the older `bun.lockb`, a package that asks for a folder of the project, and
  a `node_modules` folder that is a link to another one.
- Bun trusts some packages, such as `esbuild`, to run their install scripts. This install does not run them,
  but a usual `bun install` in another copy of the project does. The report names such packages, and
  `bun install --ignore-scripts` leaves their scripts out.

#### Python packages

Activate the virtual environment to install into, or name it with `--python PATH`. Without either, BOOM
STACK refuses: it never picks a Python on its own.

```bash
boomstack install pip requests==2.34.2 --execute
```

1. pip (23.0 or later) works out which packages are needed. BOOM STACK starts the pip of that environment
   without any pip configuration file or `PIP_*` variable, so that only pypi.org is asked.
2. Every package that pip would add is scanned, a few at a time. The strictest decision is the one for all
   of them, and the report names the package that it comes from. Packages that are installed already and
   fit are listed, but not scanned, and stay as they are. If another version is needed, pip replaces the
   one that is there, and the report names both. Two packages that would put different content in the same
   place, such as a module `helper` in each, are a Warn: pip would let one overwrite the other without a word.
3. After an Allow, or a Warn that you confirm, pip installs exactly those files: each one is pinned to its
   version and to the sha256 of the scan, so pip refuses a file that was exchanged since.
4. BOOM STACK compares what pip reports, and what is in the environment afterwards, with the plan. If
   anything else was installed or changed, the run fails with exit 5. If another program changes the
   environment while you read the report, nothing is installed.

Only wheels are installed. A source distribution would have to run its own code to be built, so a package
without a wheel for that Python is refused (exit 5). A Python that belongs to the operating system is
refused as well. With `--no-deps`, which this needs, pip does not warn if a new version does not fit
another package that was installed before.

### 5. Guard calls to AI services

```bash
boomstack ai serve
```

This starts a gateway on your machine. Set the address it prints as the base URL of an app that uses an
AI service. Each call is checked before it leaves the machine: secrets and personal data are replaced by
placeholders such as `[EMAIL_1]`, and the answer gets the real values back. Only apps that use the
gateway are protected, and patterns miss data without a fixed shape, such as names. The policy can also
send risky calls to an AI of your own, and be introduced in stages: `log`, `warn`, `block`. To try it
without sending anything:

```bash
echo "Mail asha.rao@college.example, password: hunter2xyz" | boomstack ai check -
```

[docs/shadow-ai.md](docs/shadow-ai.md) explains the levels, the guardrails, the policy file and the limits.

## Commands

| Command | Behavior |
| --- | --- |
| `boomstack scan <name[@version]> \| <./file.tgz>` | Download and analyse a package without installing it; prints Allow, Warn or Block (exit 0, 3 or 4) |
| `boomstack scan ... --pm bun` | The same for a project that uses Bun, which can run more files of a package |
| `boomstack scan <name[==version]> --pm pip` | The same for a project on PyPI, or a local `.whl` or source distribution |
| `boomstack scan ... --pm pip --python PATH` | Check the file for that Python or virtual environment, not for the Python that runs BOOM STACK |
| `boomstack scan ... --json` / `--json-out FILE` | Emit the `boomstack.report/v1` JSON report ([contract](docs/report-v1.md), [sample](samples/report-v1.sample.json)) |
| `boomstack scan ... --ci` | CI mode (also when `CI=true`): a Warn is decided by the policy, Block by default |
| `boomstack install npm <name[@version]>` | Scan the package and everything npm would add with it, then show the decision for all (dry run) |
| `boomstack install npm ... --execute` | The same, then install exactly the scanned files with scripts disabled if the policy allows it (exit 5 if npm fails, or anything else is in place afterwards) |
| `boomstack install bun ...` | The same as `install npm`, with Bun |
| `boomstack install pip <name[==version]>` | Scan the package and everything pip would add with it, then show the decision for all (dry run) |
| `boomstack install pip ... --execute` | The same, then install exactly the scanned files if the policy allows it (exit 5 if pip fails, or anything else is in place afterwards) |
| `boomstack install pip ... --python PATH` | Install into that Python or virtual environment, not into the active one |
| `--policy FILE` / `--config FILE` | Use your own policy or override the defaults in `src/boomstack/defaults.toml` |
| `boomstack plugin list` | List the plugins every scan runs, built-in and added |
| `boomstack plugin add <file.py> [--mandatory\|--optional] [--yes]` | Add [a check of your own](docs/plugins.md) to every scan |
| `boomstack plugin remove <id>` | Take out a plugin that was added |
| `boomstack ai serve [--port N]` | Run the local gateway that checks and guards AI calls |
| `boomstack ai check <file> [--service ID] [--json]` | Show what the gateway would do with a call, without sending it ([exit codes](docs/shadow-ai.md#exit-codes)) |
| `boomstack dashboard send --server URL [--follow]` | Send this machine's audit events to [your dashboard](docs/dashboard.md) |
| `boomstack ai audit <logfile> [--json]` | List the AI services in a proxy, DNS or web server log |

### Packages in a policy file

Rules and exceptions name a package as `[ecosystem:]name[@version]`. A name without a prefix is an
npm package; `pypi:` names a PyPI project. The same name can belong
to unrelated packages in the two, so an entry for one never applies to the other.

```toml
[[exception]]
package = "sharp@0.33.5"        # npm; an exception always names one exact version
allow_signals = ["hooks.present"]
reason = "native build reviewed by the team"
expires = 2027-03-01

[[rule]]
id = "no-left-pad"
when = { package = "left-pad" } # every version
action = "block"
```

A `pypi:` entry applies to `scan --pm pip` and to every package of an `install pip`. An exception waives
a finding, but does not make an incomplete scan complete.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Allowed (with `install ... --execute`: installed, and what was installed is what was scanned) |
| 1 | Internal error, or an install whose audit event could not be written |
| 2 | Usage error: bad package name, version range, missing file, invalid policy, no `package.json`, no virtual environment |
| 3 | Warn that was not confirmed |
| 4 | Blocked by the policy |
| 5 | npm or pip is missing or failed, or what was installed does not match the scan or could not be checked |

## Development

```bash
python -m pip install -e ".[dev]"
pytest -q
ruff check .
```

The tests never leave this machine. Some run a real pip or npm in a throwaway
folder, against a package index that the test serves itself; those for npm are
skipped if there is none. Every test package is handmade and harmless
(`tests/fixtures/`).

`python -m tools.benchmark` scans every fixture, `express@5.2.1` and
`requests==2.34.2` five times each and rewrites [docs/benchmark.md](docs/benchmark.md)
with the decisions and scan times it measured (`--offline` leaves out the two real
packages and needs no network).
`python -m tools.ai_benchmark` does the same for the AI checks and rewrites
[docs/ai-benchmark.md](docs/ai-benchmark.md); it needs no network.

`python -m tools.ai_evaluation` measures the AI checks on public datasets, in the steps `sample`, `measure`
and `report`, and writes [docs/ai-evaluation.md](docs/ai-evaluation.md). Its docstring says which files to
download first. They hold prompts of real people and stay outside the repository.

`python -m tools.evaluation` measures the package scanner on real malicious and harmless packages, in the
steps `select`, `fetch`, `scan` and `report`. **`fetch` downloads real malware.** It stays in encrypted archives
in `~/.cache/boomstack-evaluation`, and `scan` opens it only in memory, in a sandbox without network
access that needs Linux and bubblewrap. Never unpack these files yourself. `report` needs no downloads: it reads
`evaluation/results.jsonl`.

## Project layout

```text
.
├── assets/
│   ├── BOOM STACK LOGO.png
│   ├── BOOM STACK.mp4
│   ├── BOOM_STACK_The_Gatekeeper.mp4
│   ├── BOOM_STACK_teaser.mp4
│   └── boom-stack-walkthrough.gif
├── docs/                   # Architecture, report format, benchmark, real packages, demo script
├── pyproject.toml
├── tests/                  # Unit tests and the handmade fixture builder
├── tools/                  # Fixture benchmark and the popular-name list builders
├── web/                    # Project website, report viewer and the page of the dashboard
├── dashboard/              # Server of the dashboard (Node.js and MongoDB)
└── src/
    └── boomstack/
        ├── cli.py          # The root command
        ├── commands.py     # The scan, install and plugin commands
        ├── scan.py         # One scan, from the typed target to a decision
        ├── evaluate.py     # From an acquired package to a decision
        ├── models.py       # The records the stages exchange
        ├── advisories.py   # Known-malicious lookup in OSV, with an answer cache
        ├── report.py       # report/v1 JSON and the terminal view
        ├── audit.py        # Audit log events
        ├── share.py        # Sends them to a dashboard, if asked to
        ├── acquisition/    # Registry resolution, download, integrity, archive reading
        ├── features/       # Feature extraction from install scripts and code
        ├── plugins/        # Built-in detection plugins, and those that a user adds
        ├── risk/           # Rules and risk score
        ├── policy/         # Policy engine and default policy
        ├── installers/     # The install gate, and how each package manager installs
        ├── shadow_ai/      # AI gateway, guardrails and log audit
        └── ecosystems/     # Names, versions and registry data of each ecosystem
```

[docs/architecture.md](docs/architecture.md) follows a scan through these parts and lists what a new
package ecosystem has to provide.

## Roadmap

- [x] Add the CLI commands for npm and PyPI package inspection.
- [x] Fetch registry metadata and record audit events.
- [x] Score npm packages and gate their installation (Allow / Warn / Block).
- [x] Block versions OSV lists as malicious before downloading them.
- [x] Measure decisions and scan time on the handmade fixtures.
- [x] Fetch, verify and read PyPI packages without installing them.
- [x] Analyse the code of Python packages.
- [x] Gate pip installs, with every package that they add.
- [x] Scan the dependencies of npm packages before installing them.
- [x] Build Shadow AI log analysis and a gateway that guards AI calls.
- [x] Show AI calls and package checks of several machines on one dashboard.
- [x] Add a plugin interface for risk scorers.
- [x] Evaluate detection quality, false positives, and latency.
- [x] Add signs for what the first evaluation missed.
- [ ] Find hijacked packages more often: the evaluation still misses most of them.

## About

Student project by Group 3, B.E. Information Technology, APCOER Pune.

No software license is currently specified. Contact the project maintainers
before reusing or redistributing this code.
