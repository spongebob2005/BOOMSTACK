# Architecture

How a scan flows through the code, and what a new package ecosystem has to provide.

npm packages are scanned completely. PyPI packages are fetched, verified and read, but their code is not
analysed yet, so their scans are always incomplete. The parts that judge a package do not depend on an
ecosystem, so that one can be added without rewriting them.

## One scan

| Step | Code | Result |
|---|---|---|
| Resolve, look up, download, verify, read | `acquisition/`, `advisories.py`, `ecosystems/` | `Acquisition`: identity, archive contents, history |
| Extract | `features/` | `Extraction`: observations and features |
| Judge | `plugins/` | Findings with evidence |
| Score | `risk/` | `RiskAssessment` |
| Decide | `policy/` | Allow, Warn or Block |
| Report and record | `report.py`, `audit.py` | `boomstack.report/v1`, the audit log |
| Install, if asked and allowed | `installer.py` | The scanned version, scripts disabled |

`scan.py` runs the first step and hands over to `evaluate.py`, which runs extraction to policy. Package
code is never executed, and archives are read in memory.

The first two steps share one `Deadline` (`deadline.py`, `limits.scan_timeout_s`). Their loops check it and
keep what they have found when it passes. Work that has no loop to check it in, such as a request to a
server that does not answer, runs in a thread that is no longer waited for. The steps after them always
run, on whatever was found, and the scan is then incomplete.

An archive is only trusted to hold what was read from it if every header has the plain form that all tools
read alike (`acquisition/tar_entries.py`). Python and npm disagree on damaged or unusual ones, so that a
file could be installed that the scan never saw. Such an archive is still read as far as possible, and the
scan is incomplete. Wheels and zip files are held to the same standard (`acquisition/zip_entries.py`).

`acquisition/pipeline.py` fixes the order for every ecosystem: resolve, look up, download, verify, read. A
version that OSV lists as malicious is not downloaded, and bytes that do not match the registry's hash are
not read. The ecosystem's module (`acquisition/acquire.py` for npm, `acquisition/pypi.py`) says which file
a request leads to, how to check its bytes and how to read them.

## The file pip would install

A version on PyPI is a set of files, and a scan is only worth something for the one that gets installed.
`ecosystems/pypi/select.py` therefore follows pip's own order of choice, for the Python that runs
BoomStack. The index, the file name and the metadata in the file must agree on project and version. If the
file asks for another Python than the index says, pip would drop it for another version, so the scan is
incomplete.

## Package managers and ecosystems

An ecosystem is where a name is registered; a package manager is the program that installs it.

| Package manager | Ecosystem |
|---|---|
| `npm`, `bun` | `npm` |
| `pip` | `pypi` |

Every `PackageIdentity` stores the package manager, and the ecosystem is derived from it. Names,
advisories, cached answers and policy entries belong to an ecosystem, because the same name can be an
unrelated package in another one. `bun` is defined here but cannot be scanned yet.

## Adapters translate, plugins judge

A plugin never reads registry metadata or source code. The ecosystem's own code translates both into
neutral records:

| Record | What it says | npm source | PyPI source |
|---|---|---|---|
| `PackageHistory` | age, releases, publishers, repository | packument (`ecosystems/npm/history.py`) | file list and metadata (`ecosystems/pypi/history.py`); PyPI does not name publishers |
| `Observation.capability` | what a piece of code can do or tries to hide | JavaScript syntax tree (`features/js_ast.py`) | not yet |
| `Observation.kind` | what was seen, in the terms of the language | the same, and install scripts (`features/scripts.py`) | not yet |
| `PackageReference` | how a policy names a package | `ecosystems/reference.py` | the same |

`code-behaviour` judges only capabilities. `install-hooks` judges the `script.*` kinds, which describe
install steps. Features use `kind`, because their published definitions are about JavaScript.

## Adding an ecosystem

1. **Names and versions:** what is valid, and which spellings mean the same package. Add them to
   `ecosystems/reference.py`.
2. **Acquisition:** a function that resolves a request to a `Release`: one exact version and file, how to
   verify its bytes against the registry's hash, and how to read it within the configured limits.
3. **History:** translate the registry's metadata into `PackageHistory`.
4. **Extraction:** return an `Extraction` in which every observation states its capability, or that it has
   none, and list in `script_files` the files that run at install time. Code written inside an install
   command is judged like code in a file. `evaluate.py` chooses the extractor; without one, every scan of
   the ecosystem is incomplete.
5. **Advisories:** the ecosystem's name in OSV.
6. **Plugins:** add the ecosystem to a plugin's `ecosystems` once it has been tested there.

Rules every adapter follows:

- Registry data and package contents are untrusted. A malformed answer is a failed stage or an unknown
  value, never an exception and never a sign of safety.
- Everything that takes time grows with the size of the input, not faster, and checks the deadline. Code
  that runs at install time is analysed first, and what was not finished is listed in `unfinished`.
- Anything that could not be checked leaves the scan incomplete. An incomplete scan is never reported as
  low risk.
- A mandatory plugin that does not run leaves the scan incomplete, so a half-added ecosystem cannot
  produce a clean result.
