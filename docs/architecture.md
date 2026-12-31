# Architecture

How a scan flows through the code, and what a new package ecosystem has to provide.

Packages from npm and PyPI are scanned before they are installed. The parts that judge a package do not
depend on an ecosystem, so that one can be added without rewriting them.

## One scan

| Step | Code | Result |
|---|---|---|
| Resolve, look up, download, verify, read | `acquisition/`, `advisories.py`, `ecosystems/` | `Acquisition`: identity, archive contents, history |
| Extract | `features/` | `Extraction`: observations and features |
| Judge | `plugins/` | Findings with evidence |
| Score | `risk/` | `RiskAssessment` |
| Decide | `policy/` | Allow, Warn or Block |
| Report and record | `report.py`, `audit.py` | `boomstack.report/v1`, the audit log |
| Install, if asked and allowed | `installers/` | What was scanned, scripts disabled |

`scan.py` runs the first step and hands over to `evaluate.py`, which runs extraction to policy. Package
code is never executed, and archives are read in memory.

The first two steps share one `Deadline` (`deadline.py`, `limits.scan_timeout_s`). It is put off once it is
known how much Python code there is (`limits.python_s_per_mb`). Their loops check it and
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

The registry's document about an npm package grows with every version, and its publisher decides by how much. One that
is over the limits must not keep the code from being scanned, so `look_up` in `acquisition/acquire.py` then asks for
the document of the one version. That is only done at a limit. An answer that is malformed or contradicts itself is a
failed stage, because a second answer from the same place would not make it right. Without the history, there is no
`PackageHistory` at all: one with a single version in it would look like that of a new package. The scan is incomplete.
For PyPI a limit still ends the scan: its index only lists files and stays far below it.

## The file pip would install

A version on PyPI is a set of files, and a scan is only worth something for the one that gets installed.
`ecosystems/pypi/select.py` therefore follows pip's own order of choice, for the Python that runs
BoomStack or the one named with `--python`. `ecosystems/pypi/environment.py` finds that Python and asks it
which files it can install; it is never guessed from the current folder, which could hold a prepared one.
The index, the file name and the metadata in the file must agree on project and version. If the
file asks for another Python than the index says, pip would drop it for another version, so the scan is
incomplete.

## An install with everything it adds

A dependency runs like the package that needs it, so an install judges everything that it would add:

| Step | Code for npm | Code for pip | Result |
|---|---|---|---|
| Plan | `installers/npm_resolve.py`, `npm_plan.py` | `installers/pip_plan.py` | `InstallPlan`: every file that would be installed, with its hash |
| Scan | `tree.py`, `workers.py` | the same | One report for each file, from a process of its own |
| Compare | not needed: every package has its own folder | `installers/conflicts.py` | Packages that would change files of each other, or of one that is installed |
| Decide | `tree_report.py` | the same | One report and one decision, the strictest of all |
| Gate | `installers/gate.py` | the same | The rules that hold for every package manager |
| Install | `installers/npm_install.py` | `installers/pip_install.py` | Only those files, each held to its hash |
| Confirm | `installers/npm_check.py` | `installers/pip_check.py` | Whether exactly those files are in place, and nothing else changed |

What differs between the package managers for the plan, the scans and the report is in `asked.py`.

### pip

pip itself makes the plan, because any other answer to which versions fit together could differ from what
pip does later. BoomStack keeps no package files, so pip downloads them again; the sha256 of the scan is what
makes them the same files. `installers/pip.py` decides how pip is run: without any configuration, and
unable to start another program, so that it cannot build a source distribution.

pip leaves out a package that is there in the wanted version, wherever that came from, and still ends with
success. So its own report must name every file of the plan. The environment is then read from outside:
to start its Python would run whatever the new packages run whenever Python starts.

### Bun

Bun uses the registry of npm, so the scans are the same. `installers/node_install.py` has what an install with
Bun shares with one with npm: the project gets the planned lockfile, the package manager runs without a package
name, and in every case but success the project gets its own files back. The code for Bun is in `bun_resolve.py`,
`bun_plan.py`, `bun_install.py` and `bun_check.py`. It differs where Bun does:

- Bun keeps no record of what is in `node_modules`, and can put a package in another folder than the lockfile
  says. So the check goes by content: every folder that is new must have the files of a scanned package
  (`unpacked.py`). The scans of a tree keep the hash of each file for that.
- A folder with the right name and version counts for Bun as installed, whatever else is in it. If a package that
  is in the plan has such a folder with other files, the install is refused before it starts.
- Bun follows links in `node_modules` and would write to where they lead, so a link on the way to a package is
  refused.
- Its settings can load code, name other registries or turn off the check of hashes. It cannot be given other
  values for all of them, so each file is kept away from it in its own way; `bun_install.py` and `bun.py` say how.
- Older versions can take packages from a cache in the project, and Bun does not check the hash of what is in a
  cache. The comparison of the files finds that.
- Bun runs TypeScript and JSX in packages, and finds more files than Node does: `x.ts` for `./x.js`, whatever the
  `paths` of a `tsconfig.json` in the package say, and the module that a comment such as
  `@jsxImportSource ./lib` names. A scan for Bun follows all of them, whichever version of Bun would take them.
  So does a scan for npm if an install script starts Bun or another program that runs TypeScript.

### npm

npm makes the plan too, with `--package-lock-only` in a copy of the manifests and the lockfile. The result is a
lockfile for the whole tree. `npm_plan.py` takes from it what `node_modules` does not have yet, and refuses what
does not come from the registry. The registry also has to confirm every hash, because a project can bring a
lockfile of its own.

For the install the project gets that lockfile, and npm runs without a package name, so that it has nothing left
to decide. It checks the hash of what it downloads, but not of folders that are there: without its record in
`node_modules/.package-lock.json` it keeps them and records the hash that the lockfile has. So a folder without a
record is refused before, and the check afterwards wants a new folder for every planned package. In every case but
success the project gets its own two files back.

The record is about archives and not about files: npm 12 can patch a package after it has checked the hash, and
records the same hash. A project with patches is refused, and the check also compares the files of each new package
with the scanned ones (`unpacked.py`, as for Bun). It allows for what npm always changes, such as the name of a
`.gitignore`. A planned package may only be missing if it is optional, or if nothing needs it.

`installers/npm.py` decides how npm is run. It has to run in the project, and there it reads the `.npmrc`:

- On Windows `npm.cmd` looks for npm in the folder that the setting `prefix` names, so a project could have its own
  code started. `prefix`, and every other setting that changes what is installed or where, is therefore given in
  the environment, which comes first.
- The `npm` on the PATH can be a shim of Corepack. That starts the version that `packageManager` in the project's
  manifest names, and a `.corepack.env` beside it can say from which folder. Both are turned off for Corepack, so
  it starts the npm that the person chose.
- npm does not get the variables of the person that make Node.js load code, such as `NODE_OPTIONS`: a path in them
  can be relative, and then it leads into the project.
- A version manager starts the real npm as another process. If npm takes too long, `installers/programs.py` stops
  all of them, as one that lives on could still write to files that were put back.
- An address in there can have a variable of the person in it: `proxy=http://${TOKEN}@host` would send all requests,
  and a secret, to somebody else. So the settings for the network are given as well. `ca` and `cafile` cannot be
  taken back that way; they can make the install fail, but every file still has to have the planned hash.
- npm 10 and older run the `prepare` script of a package that they link to, in spite of `--ignore-scripts`. They
  link to workspaces, but also if packages of the registry need each other in a circle. The shell for scripts is
  therefore set to a file that does not exist: the script cannot start, and the install fails.

## Package managers and ecosystems

An ecosystem is where a name is registered; a package manager is the program that installs it.

| Package manager | Ecosystem |
|---|---|
| `npm`, `bun` | `npm` |
| `pip` | `pypi` |

Every `PackageIdentity` stores the package manager, and the ecosystem is derived from it. Names,
advisories, cached answers and policy entries belong to an ecosystem, because the same name can be an
unrelated package in another one.

## Adapters translate, plugins judge

A plugin never reads registry metadata or source code. The ecosystem's own code translates both into
neutral records:

| Record | What it says | npm source | PyPI source |
|---|---|---|---|
| `PackageHistory` | age, releases, publishers, repository, build records, and the version before this one | packument (`ecosystems/npm/history.py`) | file list and metadata (`ecosystems/pypi/history.py`); PyPI does not name publishers |
| `Manifests` | dependencies, install scripts and commands, according to the index and to the file | packument and `package.json` (`ecosystems/npm/manifest.py`) | hash of the separate metadata, `METADATA` or `PKG-INFO` (`ecosystems/pypi/manifest.py`) |
| `Observation.capability` | what a piece of code can do or tries to hide | JavaScript syntax tree (`features/js_ast.py`) | Python syntax tree (`features/py_ast.py`) |
| `Observation.kind` | what was seen, in the terms of the language | the same, and install scripts (`features/scripts.py`) | the same, and what runs by itself (`features/python_extract.py`) |
| `PackageReference` | how a policy names a package | `ecosystems/reference.py` | the same |

The index and the file describe a version in separate documents, and a publisher can make them differ. npm
[refuses](https://github.blog/changelog/2023-09-27-block-npm-package-publishes-when-names-and-versions-dont-match-between-manifest-and-tarball-package-json/)
another name or version since 2023, but has not announced a check of the rest. npm and Bun take the dependencies
and the commands from the index, pip reads the metadata from there, and people read either one.
`manifest-integrity` reports any difference. npm rewrites some fields when it publishes, so the translation gives
both documents the form that they have after that. Install scripts, commands and settings that only the index names
are also followed into the files, like those of the `package.json`.

A wheel also has a list of its own files with their hashes, `RECORD`. The
[standard](https://packaging.python.org/en/latest/specifications/binary-distribution-format/) asks installers to
refuse a wheel that does not fit it, but [pip does not check](https://github.com/pypa/pip/issues/4705), and PyPI
only compares the names. `ecosystems/pypi/record.py` reads every file to its end for that, also the large binaries
of which the analysis sees only the start, and `ArchiveContents.file_list` says what does not fit. That finds a wheel
that was changed after it was built. It does not find one that was built to do harm, whose list is right. All of
torch (519 MB) takes about five seconds.

What is new in a version is seen by comparing it with an earlier one (`ecosystems/earlier.py`). That is the
highest lower version that was out at least three days before, if there is one, so that two releases in a row do not
hide what the first one added. PyPI does not list dependencies, so for that a scan asks for the metadata of one
older wheel. If it does not get it, `EarlierVersion.problem` says why, and the scan is as complete as without it.
Two plugins use it: `dependency-risk` for what the version newly depends on, and `provenance` for a signed build
record that the earlier version had and this one lacks.

A package on npm can also bring a lockfile, `npm-shrinkwrap.json`. If its entry in the registry says so, npm up to
version 11 installs what the lockfile names, whatever the `package.json` asks for. `ecosystems/npm/lockfile.py` reads
it, and `dependency-risk` reports a package in it that takes the place of another. An install through the gate does
not rely on this: it scans every package of npm's own plan, which already follows the lockfile.

`code-behaviour` judges capabilities, and the kinds for Python files whose code could not be read.
`secret-exfiltration` judges how capabilities meet: a secret and the network in one file, or in the code that runs by
itself. The list of places and variables that hold secrets is in `features/known_places.py`, for all languages.
`install-hooks` judges the kinds that describe what runs without being asked for: the `script.*` kinds, and
the `py.*` kinds for start-up files and for what an install puts in place. Features use `kind`, because
their published definitions are about JavaScript; a Python scan has none.

An install script is followed through every language that it can lead to. `features/scripts.py` reads the commands of
shells, Makefiles and other scripts. It gets those of a `binding.gyp` from `features/gyp.py`, which reads the file as
the Python expression that it is, and those that JavaScript starts from `features/js_ast.py`. Python files go through
the same analysis as a package from PyPI. `features/sending.py` says for all of them whether a command sends
something, by the program that it runs.

## Plugins that a user adds

`boomstack plugin add` puts a check of the user's own beside the built-in ones; [plugins.md](plugins.md) says
how to write one. It has the same form, but nothing vouches for its code:

| Step | Code |
|---|---|
| Read what the file says about itself, without running it | `plugins/store.py` |
| Keep a copy with its sha256, and refuse to scan if the copy was changed | `plugins/store.py` |
| Run it in a process of its own, and check every value of its answer | `plugins/external.py`, `plugins/child.py` |
| What it may import | `plugins/api.py` |

It gets the same `AnalysisContext` as the others, so it can also read the text of the files. All its signals are
in a family of its own (`x_` and its id), so it can raise the risk but cannot make a built-in rule fire. The process
keeps a faulty plugin away from the scan. It is not a sandbox.

## When Python code runs

An npm package names its install scripts. A Python package does not, so `features/python_extract.py` works
out when code runs and marks each observation:

| Mark | The code runs | Starting from |
|---|---|---|
| `in_script` | when pip builds the package | `setup.py`, a build backend inside the package, or code in the settings of a build tool |
| `at_start` | whenever Python starts | `.pth` and `.start` files, `sitecustomize` and `usercustomize` |
| `at_import` | when the package is imported | code outside functions, and functions that this code calls |
| `called_at_import` | the same | only what is plainly called, for findings that would be wrong about most libraries |

From there it follows imports and files named by a constant (`features/python_files.py`), as Python would
find them. The first two marks raise the severity of a finding, because nobody has to use the package for
that code to run. The third only decides which evidence is shown first: nearly all code runs on import.

Only Python is followed. If a build uses CMake, Meson, Cargo, make or a tool that is not known here, the
report says so, and `features/other_builds.py` searches the files of that tool, and the scripts they name,
for commands that download something. Machine code is reported, but not looked into.

## Python code that hides in data

`exec("".join(chr(n ^ 7) for n in DATA))` has no encoded text that a pattern would find, and endless other
spellings. Two checks look at what is run instead of at how the data looks:

- `features/py_decoded.py` follows a value back from the place that runs it, through variables, containers
  and the functions of the file. It is reported if data in the package becomes the code by a step that makes
  other characters of it. Nothing is decoded and nothing is run.
- `features/shifted.py` looks for code of which every character was changed by the same key. The
  difference between two neighbours stays the same, so the key does not matter. This only counts in a file
  that runs something that is not a constant.

Neither sees everything. The first does not follow values through decorators, exceptions, operators of the
package's own classes, `if` statements that set a value, or names and encodings that are only known when the
code runs (`globals()[name]`), and the second needs one key for all characters. Both miss a text whose way
back is in another file, code with noise at irregular places that a loop takes out, an order that a random
generator with a fixed seed gives, and data that looks like ordinary sentences.

## Calls to AI services

`shadow_ai/` is separate from the package gate, which never imports it. It reuses the gate's severity
weights, cut-offs and audit log. [shadow-ai.md](shadow-ai.md) describes what it does.

| Step | Code |
|---|---|
| Receive a call, forward it, pass the reply on | `gateway.py` |
| Walk the JSON of a call, take out files and tools | `body.py` |
| Find secrets and personal data in a text | `detect.py` |
| Rate the call, redact or reroute it, check it again | `guard.py` |
| Clean the answer and put values back | `answers.py`; `replies.py` for the two API styles and their streams |
| Which services exist, and which are approved | `services.py`, `policy.py` |
| Find services in network logs | `logs.py` |

Rules it follows:

- A call that cannot be read, or a check that fails, blocks the call.
- A rerouted call goes to the local AI or nowhere, and without the app's key.
- What is forwarded is written from what was checked, never copied from what the app sent.
- Placeholders are numbered in document order with the messages last, so the redacted start of a chat
  is the same on every turn, and no value is kept after its call.
- Nothing the gateway prints or writes to the audit log quotes a call.

## The dashboard

`share.py` reads the audit log and sends what is new to a server, only when `boomstack dashboard send`
runs. The gate and the gateway do not know about it. The server in `dashboard/` keeps a list of
allowed fields, stores them in MongoDB under the id of the event, so a repeated event changes nothing,
and serves the page that is built from `web/src/pages/dashboard/`. [dashboard.md](dashboard.md) says
how to run it.

## Adding an ecosystem

1. **Names and versions:** what is valid, and which spellings mean the same package. Add them to
   `ecosystems/reference.py`.
2. **Acquisition:** a function that resolves a request to a `Release`: one exact version and file, how to
   verify its bytes against the registry's hash, and how to read it within the configured limits.
3. **History and manifests:** translate the registry's metadata into `PackageHistory`, and what the index and
   the file say about the version into `Manifests`. Two documents that mean the same have to be equal.
4. **Extraction:** return an `Extraction` in which every observation states its capability, or that it has
   none, and list in `script_files` the files that run at install time. Code written inside an install
   command is judged like code in a file. Register the extractor in `evaluate.py`.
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
