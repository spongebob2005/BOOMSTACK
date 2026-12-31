# BOOM STACK report contract and web tokens

Sections 6 and 7 of the design document, kept in the repository next to the code that implements
them (`src/boomstack/report.py`). The sample referred to below is
[`samples/report-v1.sample.json`](../samples/report-v1.sample.json). A second one,
[`samples/report-v1.tree.sample.json`](../samples/report-v1.tree.sample.json), is about a package with
dependencies (6.10). Both are rebuilt with `python -m tests.fixtures.report_sample`.

## 6. JSON report contract: `boomstack.report/v1`

Produced by `boomstack scan --json`, `boomstack install npm|bun|pip ... --json`, or `--json-out FILE`. One JSON
object, UTF-8, keys in snake_case. Sample: `../samples/report-v1.sample.json` (a block case with every
section populated).

### 6.1 Top level

| Field | Type | Notes |
|---|---|---|
| `schema` | string | Always `"boomstack.report/v1"` for this version |
| `generated_at` | string | RFC 3339 UTC timestamp |
| `tool` | object | `{ name: "boomstack", version }` |
| `command` | `"scan" \| "install"` | |
| `mode` | `"developer" \| "ci"` | |
| `package_manager` | `"npm" \| "bun" \| "pip"` | The one that would install the package; present even when `package` is null. Reports written before this field was added do not have it |
| `target` | object | `{ kind: "registry" \| "local", spec: string \| null, path: string \| null }` |
| `package` | object \| null | null only if resolution failed (6.2) |
| `stages` | array | Ordered pipeline stages (6.3); always all ids, in order |
| `features` | object \| null | `{ schema, extractor_version, values: { key: bool \| int } }`; null for Python packages, because the features are defined for JavaScript |
| `plugins` | array | `{ id, version, mandatory, status, duration_ms, error: string \| null, sha256: string \| null }`; status `"finding" \| "no_finding" \| "skipped" \| "error"`. A mandatory plugin that was skipped or failed leaves the scan incomplete. `sha256` is that of the file of a [plugin that the user added](plugins.md), and null for the built-in ones; reports written before this field was added do not have it |
| `findings` | array | 6.4; ordered by contribution, descending, ties by signal_id then location |
| `risk` | object | 6.5 |
| `decision` | object | 6.6 |
| `install` | object \| null | 6.7; null for `scan` or when no install was planned (see the implementation notes) |
| `limitations` | string[] | Plain sentences to show as-is |
| `exit_code` | integer | Same as the process exit code (6.8) |
| `duration_ms` | integer | Whole run |
| `dependencies` | array \| null | 6.10; the other packages that an install would add. Null if they were not looked at, which is not the same as an empty array. Reports written before this field was added do not have it |
| `already_installed` | string[] \| null | 6.10; packages that would be used as they are, and were **not scanned**. Null like `dependencies` |
| `replaced` | array \| null | 6.10; `{ name, from, to }` for every package of which another version is installed now. Null like `dependencies` |
| `conflicts` | array \| null | 6.10; packages that would change files of another one. Null like `dependencies`, and for npm, which gives every package a folder of its own |
| `for_other_systems` | string[] \| null | 6.10; `name@version` of packages in the lockfile that would not be installed on this system, and were **not scanned**. Null like `dependencies` |

### 6.2 `package`

`ecosystem` (`"npm"` or `"pypi"`), `name`, `version` (exact), `registry` (URL or null for local), `tarball_url` (or null),
`integrity` (SSRI string), `integrity_source` (`"registry" | "computed"`), `integrity_verified` (bool; false
for local files and for mismatches), `sha256`, `size_bytes`, `file_count`.

### 6.3 `stages[]`

`{ id, label, status, duration_ms, detail }`. Fixed ids in order: `interception`, `resolution`,
`advisories`, `acquisition`, `integrity`, `features`, `plugins`, `rules`, `ml`, `risk`, `policy`,
`install`, `audit`. (`advisories` was added with the known-malicious lookup; reports written
before it do not have that stage.)
`status`: `"ok" | "warn" | "failed" | "skipped" | "disabled"`. `ml` is `"disabled"` in this version;
`install` is `"skipped"` for `scan`. **The landing page draws the paper's Fig. 1 from this array.**

### 6.4 `findings[]`

| Field | Type | Notes |
|---|---|---|
| `id` | string | `"f1"`, `"f2"`, ... unique within the report |
| `plugin_id`, `plugin_version` | string | `"acquisition"` for archive and integrity findings |
| `signal_id` | string | e.g. `"hooks.remote_exec"` |
| `family` | string | prefix of `signal_id` |
| `severity` | `"info" \| "low" \| "medium" \| "high" \| "critical"` | |
| `confidence` | number 0-1 | plugin's certainty the signal is present |
| `weight` | number | severity weight used (placeholder) |
| `contribution` | number | `weight * confidence` |
| `in_script` | bool | the code runs at install time |
| `at_start` | bool | the code runs whenever Python starts, whether or not the package is used. Always false for npm. Reports written before this field was added do not have it |
| `counted` | bool | true if this is the strongest finding of its family (the one scored) |
| `suppressed_by` | string \| null | exception id that removed it from scoring |
| `explanation` | string | one plain sentence |
| `evidence` | array | `{ kind: "file" \| "manifest_field" \| "metadata" \| "url", location, excerpt }`; excerpt <= 200 chars, **raw, attacker-controlled** |

### 6.5 `risk`

`score` (s, 0-1), `band` (`"low" | "medium" | "high" | "critical" | "unknown"`), `complete` (bool),
`incomplete_reasons` (string[]), `components` (`{ s_rule, s_plugin, s_ml }`, `s_ml` null when disabled),
`aggregation` (`"max(s_rule, s_plugin)"`), `ml` (`{ enabled: false, reason }`), `family_scores` (object),
`rules_fired` (`{ id, score, description }[]`), `thresholds` (`{ medium, t1, t2, calibrated: false }`),
`reasons` (string[], the top reasons as printed).

### 6.6 `decision`

`action` (`"allow" | "warn" | "block"`), `rule_id`, `policy_version`, `policy_source` (`"builtin"` or the
file path), `policy_sha256`, `exception_id` (string | null), `confirmed_by_user` (true/false for warn in an
interactive session, null otherwise), `effective_action` (what happened after Warn handling: `"allow" |
"block"`), `decided_by` (`{ name, version }` | null: the package that the decision comes from, 6.10).

### 6.7 `install`

`attempted` (bool), `argv` (string[]), `npm_version`, `exit_code`, `scripts` (`"ignored"`, or `"none"` if
packages of this kind have no install scripts, as wheels), `post_check`
(`{ status: "passed" | "failed" | "skipped", lock_version, lock_integrity }`; for npm, version and hash of the
package that was asked for, as npm recorded them, and for Bun those of the scanned files that are in its folder),
`unscanned_packages` (int: packages that were added or
changed, but are not among those that were scanned; any of them fails the check), `installer` (string \| null:
the program and its version, `"pip 26.3"`), `requirements` (string[]: one line for each file that may be
installed, `name==version --hash=sha256:...` for pip and `name@version sha512-...` for npm and Bun). Reports written
before the last two were added do not have them, and older ones for npm have no requirements and count the
packages that came with the scanned one in `unscanned_packages`.

### 6.8 Exit codes

| Code | Meaning |
|---|---|
| 0 | Allowed (and, with `--execute`, installed and post-check passed) |
| 1 | Internal error |
| 2 | Usage error (bad spec, version range, invalid policy) |
| 3 | Warn not confirmed |
| 4 | Blocked by policy |
| 5 | Install failed or post-install integrity mismatch |

### 6.9 Compatibility rules (for the teammate)

- Within v1, changes are **additive only**: new fields may appear; existing fields keep name, type and meaning.
- Consumers must ignore unknown fields and render unknown enum values generically (for example as a grey
  "other" badge), because enums such as `signal_id` and `stage.status` will grow.
- A rename, removal or type change makes it `boomstack.report/v2`.
- `evidence[].excerpt`, `explanation` built from package data, `package.name`, and anything else derived from
  the package can be attacker-controlled. **Insert it as text (`textContent`), never as HTML (`innerHTML`)**,
  or the landing page has an XSS hole when it displays a malicious package's report.
- Label the thresholds as placeholders. `thresholds.calibrated` is false; never present a score as a
  measured probability or accuracy.
- Never show unknown as safe. An incomplete scan has band `unknown`, which gets its own colour.

### 6.10 A package with its dependencies

An install adds a package and everything it needs, so all of them are scanned and there is one decision. In
such a report `dependencies` is an array. The other fields keep their meaning:

- `package`, `stages`, `features`, `plugins`, `findings` and `risk` are about the package that was asked for.
- `decision` and `exit_code` are about **all** packages: the strictest decision of any of them. `rule_id` and
  `exception_id` are those of the package named in `decided_by`, which is null if every package is allowed. If
  several are equally strict, the package that was asked for is named, else the one with the highest score.
  So a report can have a low `risk` and a Block: **show `decided_by` next to the verdict.**
- `dependencies[]` has every other package that would be installed, the strictest decision first:

| Field | Type | Notes |
|---|---|---|
| `name`, `version` | string | |
| `tarball_url`, `integrity` | string | The file that would be installed, as in 6.2 |
| `integrity_verified` | bool | False also if it was not downloaded |
| `sha256` | string \| null | null if it was not downloaded |
| `decision` | object | `{ action, rule_id, exception_id }` for this package alone |
| `risk` | object | `{ score, band, complete, incomplete_reasons, rules_fired, reasons }`, as in 6.5. Show `reasons`: a rule can weigh more than all findings |
| `findings` | array | As in 6.4, only those with `counted: true` |
| `findings_total` | integer | How many there are; a scan of that package alone lists them all |
| `limitations` | string[] | What applies to this package only |
| `duration_ms` | integer | |

- `already_installed` names packages that are installed before and would be kept. Nobody scanned them.
  Folders of the project that are used in place of a package, such as a workspace, were not scanned either.
  `limitations` names them.
- `replaced[]` names the packages that take the place of another version, which can be the one that was asked
  for: `from` is the version that is installed now and `to` the one that would be.
- `conflicts[]` says which packages would put different content in the same place, so that one of them
  changes what another does. Each entry is `{ name, version, other, what, count }`: the package, the name of
  the project that has the same place (planned or installed, and not replaced), the first such place, such as
  `"module helper"` or `"command demo"`, and how many there are. This takes two packages, so the scan of
  neither shows it. A conflict makes an Allow a Warn with the rule `files-of-another-package`, for which
  `decided_by` is the package of the first entry. As with any Warn, the policy decides in CI. A Warn or a
  Block for another reason stays what it is.
- `for_other_systems` names optional packages of npm with another `os` or `cpu`. They are in the lockfile, so
  an install on such a system would add them. Nobody scanned them.
- If the package that was asked for is installed already, `package` is null, the `resolution` stage is `ok`,
  `risk.band` is `unknown` and the decision is about the dependencies that are new. If there are none either,
  nothing would be installed: the decision is `allow` with the rule `nothing-to-install`. That is **not** a
  statement about the package, and `limitations` says so.

## 7. Web tokens for the landing page (proposal; brand colours taken from the README badges)

| Token | On white (light theme) | Contrast | On navy `#0B1220` (dark theme) | Contrast |
|---|---|---|---|---|
| `verdict.allow` | `#15803D` | 5.02:1 | `#4ADE80` | 10.74:1 |
| `verdict.warn` | `#B45309` | 5.02:1 | `#FBBF24` | 11.22:1 |
| `verdict.block` | `#B91C1C` | 6.47:1 | `#F87171` | 6.77:1 |
| `verdict.unknown` | `#6D28D9` | 7.10:1 | `#C4B5FD` | 10.14:1 |
| `neutral.text-muted` | `#4B5563` | 7.56:1 | `#9CA3AF` | 7.37:1 |
| `brand.navy` (background) | `#0B1220` | white text 18.72:1 | - | - |
| `brand.orange` (accent) | `#FF5A1F` | 3.12:1: large text or non-text UI only | `#FF5A1F` | 6.00:1 |
| `brand.teal` (accent) | `#2EE6C5` | 1.59:1: **never text on white** | `#2EE6C5` | 11.81:1 |

Contrast ratios computed with the WCAG 2.x relative-luminance formula. All verdict pairs meet AA (4.5:1)
for normal text. Severity colours on the web reuse the verdict scale: critical/high = block colour,
medium = warn colour, low = neutral text, info = muted. As in the terminal, every badge carries its word.

Suggested page mapping: Verdict badge (`decision.effective_action`) + score gauge (`risk.score` with t1/t2
marks labelled "placeholder"); pipeline from `stages[]`; findings table from `findings[]` (severity,
signal, location, explanation, excerpt in monospace as text); "Not checked" panel from `limitations[]`.

## Implementation notes (version 0.3.0)

`boomstack scan` and `boomstack install` write reports. How they fill the contract where the
text above leaves a choice:

- **Warn in a scan.** A scan installs nothing, so there is nothing to confirm: a Warn exits 3, with
  `confirmed_by_user: null` and `effective_action: "block"`. In CI mode the policy has already turned
  a Warn into Allow or Block.
- **Warn in an install.** `install ... --execute` asks `Install anyway? [y/N]` only in an
  interactive developer session; `confirmed_by_user` is the answer (Enter and anything except `y` or
  `yes` mean no). Without a terminal it is `false` unless `--yes-warn` was given. A confirmed Warn has
  `effective_action: "allow"`; an unconfirmed one exits 3 with `effective_action: "block"`.
- **The `install` section.** It is null when nothing was planned (a Block, a Warn not confirmed with
  `--execute`, a package whose integrity was not verified, or if everything was installed before). A dry run
  (an install without `--execute`) has an object with `attempted: false` and the `argv` that `--execute`
  would run, with `npm`, `bun` or `pip` as the program name; after a Warn the dry run
  still exits 3, because an install would need the Warn confirmed. Additive fields: `install.detail` (one
  sentence on what happened) and `install.post_check.detail` (why the check passed, failed or was skipped).
- **Installs with npm.** `install npm` scans every package that npm would add or replace (6.10). `argv` names no
  package: npm gets the lockfile that it planned before, and `requirements` has what is in it. In an install,
  `argv[0]` is the full path of the npm that ran. If only `package.json` or the lockfile has to change, npm runs
  with no requirements.
- **Installs with Bun.** The same as for npm, with `package_manager: "bun"` and the ecosystem `npm`.
  `npm_version` is null and `installer` names the Bun. In a dry run `argv` has `--config=no-settings.toml`: an
  install gives the full path of an empty file there.
- **Scans for Bun.** With `package_manager: "bun"` the TypeScript and JSX files of a package are analysed as well
  (not `.d.ts`, unless something loads one). What only Bun has counts like its counterpart in Node: `Bun.spawn` is
  `exec.child_process`, `Bun.env` is `env.read`, `Bun.plugin` is `code.dynamic_eval`, and `Bun.secrets`, which reads
  the passwords that the system keeps, is `fs.sensitive_path` and a login for `secrets.credentials`. If code hands on
  all of `Bun`, for example to a function, that counts as `exec.child_process`, because it does not show which parts
  are used.
- **Installs with pip.** `install pip` scans every package that pip would add (6.10). `argv` has the options
  that pip is given, with `pip` as the program name in a dry run. In an install, `argv[0]` is the full path of
  the Python whose pip ran; the code that BoomStack starts pip with is left out. The files it installs are in
  `requirements`. `npm_version`, `lock_version` and `lock_integrity` are null, `scripts` is `"none"`, and
  `unscanned_packages` counts the packages that changed besides the planned ones. `duration_ms` covers
  pip's plan and the scans, not the install.
- **Usage errors produce no report.** An unknown package or version, a version range, an unreadable
  file, an invalid policy or a `--json-out` file that cannot be created prints a message on stderr
  and exits 2; the audit event records exit code 2. If `--json-out` fails part way through writing,
  the partial file is removed, a warning is printed and the exit code stays the decision's. `package` is null when the
  registry could not be reached or answered with unusable data. When the version resolved but the
  download failed, `package` names it, and `sha256`, `size_bytes` and `file_count` are null.
- **`integrity_source: "none"`** appears when the registry gave no hash at all, a third value besides
  the two in 6.2 (render it generically, 6.9). A legacy sha1 `shasum` is converted to an SRI string
  (`sha1-...`); a sha1 match counts as verified and also raises the `integrity.weak_sha1` finding.
  An `integrity` string in which any token of a supported algorithm is malformed is not verified at
  all (`integrity_verified: false`): a sha1 in the same string cannot stand in for the broken one.
- **Additive field `findings[].group`.** The risk engine counts one finding per *group*: the signal
  family, except that `exec`, `net`, `env`, `fs`, `os`, `secrets` and `persist` form one `capability` group.
  `counted` and the keys of `risk.family_scores` follow the group.
- **`in_script`** is true for every `hooks.*` finding (a hook runs at install by definition), and for
  other findings about code that a hook contains, runs or reaches through local requires. For a Python
  package, installing includes the build that pip does first.
- **Stage labels** are Interception, Resolution, Advisory lookup, Acquisition, Integrity, Features,
  Plugins, Rule engine, ML model, Risk scoring, Policy, Install gate and Audit log.
- **Advisory lookup.** After resolution, the exact name and version are looked up in OSV
  (https://osv.dev). An advisory with a `MAL-` id (OpenSSF malicious packages) or tagged CWE-506
  (embedded malicious code) gives an `advisory.known_malicious` finding (critical, plugin id
  `known-malicious`); the tarball is then not downloaded, `acquisition` is `skipped` and the default
  policy blocks with rule `block-known-malicious`. An advisory without either mark whose first sentences
  say that the release was malicious gives an `advisory.describes_malware` finding (high), which the
  default policy turns into a warning, or a block in CI; the package is still scanned. Other advisories give one
  `advisory.vulnerable` finding (info, not scored). A lookup that fails makes the stage `failed`,
  adds an `advisory.unreachable` or `advisory.invalid_answer` finding (info) and leaves the scan
  incomplete; the package is still downloaded and analysed. When OSV cannot be reached, a cached
  answer for the same version (at most `advisories.cache_max_age_hours` old) is used instead: the
  stage is then `warn` and `limitations` says when the answer was recorded. An answer OSV gave but
  that cannot be read (`advisory.invalid_answer`) is never replaced by a cached one. A local file is never
  looked up (stage `skipped`), and the stage is `disabled` when the lookup is turned off in
  configuration. Advisory findings cannot be waived by a policy exception.
- **Time limit.** Gathering evidence stops after `limits.scan_timeout_s` seconds, for a Python package plus
  `limits.python_s_per_mb` for every MB of Python code in it. A download that was cut
  off is a `failed` stage with an `acquisition.out_of_time` finding (high), and an archive that was not
  read to its end has an `analysis.out_of_time` finding (info). When the analysis was cut off, the
  `features` stage is `warn` and its `detail` counts the files, or `failed` if it gave no result at all.
  In every case `risk.complete` is false and `incomplete_reasons` names the time limit. All packages of an
  install together have `limits.tree_timeout_s` seconds.
- **A scan without a result.** With many packages, each scan is a process of its own. One that crashes, or that
  has to be stopped, gives an `acquisition.not_finished` finding (high) and an incomplete scan. `sha256` is null then.
- **An npm package with too large an entry.** The registry's document about a package lists all of its versions. If it
  is over `limits.max_packument_mb` or `limits.max_packument_parts`, the scan asks for the document of the one version
  and analyses the package as usual. That document says nothing about earlier versions. An
  `acquisition.history_unavailable` finding (info) therefore names the limit in its excerpt, `risk.complete` is false,
  and `limitations` names the plugins that had nothing to compare. The default policy warns, or blocks in CI, and no
  exception can waive the finding. The hash of the file is checked as ever, so an install can go on once a person
  confirms the warning. If the document of the version cannot be read either, nothing is downloaded: the `resolution`
  stage is `failed`, and its `detail` has both reasons.
- **Archives that tools read differently.** An `archive.invalid` finding (high) covers an archive that
  cannot be read, and one with entries that npm or pip could read differently from the scan, such as files
  after an empty or damaged block, or a path such as `package//package.json`. Its excerpt says what was
  found, and the scan is incomplete. Paths that differ only in upper and lower case are an
  `archive.duplicate_entry` finding (medium), and every copy is analysed.
- **Python packages.** With `scan --pm pip`, `package.tarball_url` is the wheel or source distribution that
  was scanned, `integrity` is the sha256 digest from PyPI as an SRI string, and `target.spec` is written as
  for pip (`name==version`). The `resolution` stage's `detail` and `limitations` name the file and the
  Python it was chosen for. Additional findings, all info and not scored unless noted: `release.yanked`
  (withdrawn from PyPI), `manifest.identity_mismatch` (high: the file names another project or version),
  `manifest.python_unsupported` (the file asks for another Python than the index says), `manifest.missing`
  (no metadata; high if pip could not install the file at all), `manifest.invalid` (high: metadata that pip
  refuses, because it is not UTF-8) and `archive.unsupported` (a format that is
  not read). All but the first leave the scan incomplete.
- **What runs in a Python package.** `hooks.*` findings are about the build: `hooks.runs_python` (info, since
  nearly every source distribution has a `setup.py`), `hooks.runs_native` (medium),
  `hooks.runs_other_build` (low: the build uses a tool such as CMake, Meson, Cargo or make, or one that is
  not known, and what the files of that tool do was not analysed), `hooks.downloads_requirement` (high: a build
  requirement with an address of its own) and `hooks.repository_settings` (high: the package brings the
  settings of a git, Mercurial or Jujutsu repository, which can name commands). `startup.*` findings
  are about code that runs whenever Python starts: `startup.runs_code` (medium), `startup.runs_unreadable`
  (high), `startup.runs_native` (medium), and as info `startup.unused_file` and `startup.tool_plugin`.
  `files.replaces_other` (high) is a file that takes the place of another package's or of Python's own, or
  that Python or pip would read as its settings, and `files.hidden` (high) one that Windows attaches to
  another file.
- **Code in the settings of a build.** Some tools run code or commands that `pyproject.toml`, `hatch.toml` or
  `setup.cfg` hold. It is analysed like the code of `setup.py`: the finding names the file with the settings,
  and `in_script` is true.
- **Rules for Python packages.** `build_runs_hidden_code` and `startup_runs_hidden_code` block by default,
  and `build_or_startup_uses_network` warns. So does `build_names_startup_file`: code that runs at the build
  names a file that Python runs whenever it starts, and could write one that no listing of the package shows.
- **Python code that is not analysed.** `code.compiled` (high) is a compiled file that Python runs without
  its source, `code.archived` (high) a zip file with modules that can be loaded from it, `code.compiled_copy` (info) a
  compiled file that Python makes again or ignores, and `code.not_analysed` (low) another file that can hold
  code. `code.unread_encoding` (high) is a file in an encoding that is not read, which also leaves the
  scan incomplete.
- **Python code that is hidden in data.** `obf.base64_payload` is about any encoding, in spite of its id. If a
  file runs something that it first makes out of data in the package (by decoding, by arithmetic with the
  numbers of characters, with a table of letters or by changing their order), it is reported together with
  `code.dynamic_eval` for the line that runs it. Values are followed inside one file. What a program puts
  together from what others give it, as a template engine does, does not count.
- **Pickles in Python code.** Loading a pickle calls the functions it names, so one in a string counts as an
  encoded payload (`obf.base64_payload`), unless it only makes objects of the package's own classes and the
  file has no other way to run a text as code. What it calls in the package is followed like any other call.
  A pickle in a file of its own counts only if code that loads pickles names the file, and the pickle calls
  something that no data needs, such as `os.system`.
- **Signals for what code does.** Their ids are shared by all languages, so `exec.child_process` also covers
  `subprocess` in Python, and `net.outbound` a command that downloads something with a tool such as `curl`.
  `exec.remote_command` and `fs.startup_file` (low, medium if the code runs by itself: it names a file that
  Python runs whenever it starts) are only reported for Python packages.
- **Signs that ordinary packages hardly ever show.** All are high, and critical if the code runs by itself, so
  that they warn on their own and block in an install script or a build. `net.capture_address`: an address
  that collects whatever is sent to it (`webhook.site/…`, `….oastify.com`, a complete Discord or Slack webhook, the
  token of a Telegram bot). `exec.remote_shell`: a command such as `bash -i >& /dev/tcp/…` or `nc … -e /bin/sh`,
  or JavaScript that gives a shell its input from a socket (the output of another program, as in
  `a.stdout.pipe(b.stdin)`, does not count, unless the file can put something else in its place).
  `exec.hidden_command`: PowerShell without a window or with an encoded command. `code.received_code` (npm only): `eval` or `Function` with a part of some data, such
  as `eval(response.data)`. The first three are searched for in strings and install scripts, not in comments. An
  address or a command that the code puts together while it runs is not found.
- **Inline code in an install script.** `hooks.inline_eval` (high) is code in the command itself, such as
  `node -e "..."`. A command that only loads a file of the package, `node -e "require('./x')"`, also inside
  `try {} catch {}`, counts as running that file (`hooks.runs_js`), which is analysed like any other.
- **Places that thieves look into.** `fs.sensitive_path` (low, high if the code runs by itself) and
  `hooks.sensitive_path` (high) are about code that names a place where logins or keys are kept, such as
  `~/.aws/credentials`, a file that a shell or the system runs without being asked, such as `.bashrc`, or the settings
  of an AI assistant, such as `CLAUDE.md`. A path is also recognised if the code joins it from constant parts, as in
  `path.join(home, ".aws", "credentials")`. `.env` files are not among them, because very many programs read their own.
- **Secrets that can leave the machine.** The signals of `secret-exfiltration` need two things in the same file:
  something worth stealing or changing, and a use of the network. They say what code names, not that it sends a secret.

  | Signal | What the file names | When used | Runs by itself |
  |---|---|---|---|
  | `secrets.credentials` | a place where logins or keys are kept | low | high, blocks |
  | `secrets.all_variables` | all environment variables at once | low | high, blocks |
  | `secrets.several_services` | logins or tokens of three or more services | medium | high, blocks |
  | `secrets.token_variable` | a variable such as `GITHUB_TOKEN` | info | medium |
  | `persist.autostart` | what a shell, the system or a tool runs without being asked | low | high |
  | `persist.agent_settings` | what tells an AI assistant what to do | low | high |

  "Blocks" is the rule `install_or_startup_sends_secrets`. An install script counts together with each file that it
  runs, because it can hand on what it has read. If code that runs by itself has the secret in one file and the network
  in another, that is `secrets.spread` (medium), which does not block: a large tool has both somewhere. The same goes
  for Python code that only loads a module such as `socket`, or takes an error, a constant or a type from it. For code
  that somebody has to call, different files are not connected at all.

  `secrets.at_import` (medium, Python only) is about files that do one of the first three as soon as they are
  imported. The rule `import_sends_secrets` turns it into a warning, not a block: many thieves work like that, but some
  libraries that log in to a service look the same. Only code that an import plainly calls counts here. A function that
  is just given to another one, or to a decorator, is reported like code that somebody has to call. Neither does it
  count if the import only makes a client, such as `requests.Session()`, and calls nothing that could send with one.

  The keys of AI services count as one service. The object with all variables is followed through the names, attributes
  and functions of one file, but not into another file. Going through the names of all variables counts only if the
  file also reads variables by names that change, and not in a function that is given them, as that is how compiled
  code copies an object. A command that lists them after Microsoft's compiler settings (`vcvarsall.bat && set`) does
  not count either: build tools read those settings so.
- **Dependencies from an address.** `deps.remote_address` (high) is a dependency from any place on the web, and
  `deps.repository_address` (medium) one from a source repository. For npm these are entries of `dependencies` or
  `optionalDependencies`, also if only the registry's entry or a lockfile in the package names them. Nothing at the
  address is fetched or analysed. A user name or password in it is shown as `***`.
- **New dependencies.** `deps.added` names packages that the version before this one did not depend on, without those
  on the list of popular names and those of the same npm scope. It is medium if only the third number of the version
  changed, otherwise low. `deps.lookalike_name` is a dependency with nearly the name of a popular package: high or
  medium if it is new, and low if no earlier version is known. The earlier version is the highest lower one that was
  out at least three days before. If its dependencies are not known, `limitations` says so.
- **A lockfile in an npm package.** `deps.brings_lockfile` (low) is a lockfile that npm up to version 11 follows when
  it installs the package, and `deps.lockfile_replaces` (high) one that puts another package under the name of a
  dependency. A package in the lockfile that nothing asks for is not reported on its own. An install scans every
  package that npm plans, also those.
- **A build record is missing.** npm and PyPI can show a signed record of how a file was built. `provenance.missing`
  (medium) means that the version before this one has one and this version has none, and
  `provenance.missing_for_file` (medium) that other files of the same version have one. Only the presence is
  checked, not the signature or whom it names. So no finding does not mean that a record is right.
- **Code from the network.** `code.remote_code` (high, critical if the code runs by itself) covers a download
  that the same file runs, on whichever line, as Python code or as a command, and a command that downloads
  something and runs it in a file of another build tool or in a script that the build starts. A download that
  is saved to a file which a later line starts only shows as `net.outbound` and `exec.child_process`.
  In JavaScript it is a call such as `exec` with a command that downloads something and runs it.
- **Names that only show at run time.** `code.dynamic_name` (info, low if the code runs by itself) is code that
  loads or looks up something by a name it puts together, so the scan cannot tell what. In JavaScript these are
  `require`, `import`, `Worker` and `fork` with such a name, `globalThis[name]`, a change of how Node finds files,
  and `require` itself if it is handed on, for example to a function.
- **Code that is built at run time (JavaScript).** Besides `eval` and `Function`, `code.dynamic_eval` covers the
  `vm`, `repl` and `inspector` modules, the test runner of Node, the parts of `module` that compile text or change
  what is loaded, the constructor of a function, and `Function` if it is handed on. A list of types such as
  `{ type: Function }` is only a `code.dynamic_name`. Other names are followed in one file, but not through
  properties.
- **The index and the file disagree.** What the index says about a version and the manifest in the file are
  separate documents, which can differ. `manifest.dependencies_differ`, `manifest.scripts_differ`
  (both high) and `manifest.commands_differ` (medium) name what only one of them has, or both in another way. They
  are about npm packages, where installers take a part from each. Changes that npm itself makes when it publishes do
  not count. `manifest.metadata_differs` (high) is a wheel whose `METADATA` is not the one that PyPI offers
  separately, which pip reads to find dependencies. PyPI has none for source distributions, so there is nothing to
  compare. `manifest.copies_differ` (high) is a file that describes the package more than once and not in the same
  way; this is also checked for a local file. An install script that only the index names is analysed like the
  others: its evidence has the kind `metadata` and the place in the index (`versions.1.0.0`).
- **A wheel does not fit its own list of files.** `RECORD` in a wheel names every file and its hash.
  `manifest.files_altered` is a file with another hash, `manifest.files_unlisted` one that the list does not
  name with a sha256 or stronger, and `manifest.files_missing` a name in the list without a file. All three are high,
  also for a local wheel, and `evidence` names the first five files. pip installs such a wheel without a word. What
  the list names is deleted when pip removes or updates the package, also files of other packages, so a name without a
  file is more than a mistake in a list. A few old wheels of well-known projects have such a list, too. A wheel without
  `RECORD` is a `manifest.missing`, and one that pip cannot read, because of its encoding or an empty line, a
  `manifest.invalid` (both high, and the scan is incomplete).
- **Compiled binaries.** All of a package are one `archive.binary_file` finding (info), whose `explanation`
  has their number and whose `evidence` names the first five.
- **Which files are analysed.** For npm, every `.js`, `.cjs` and `.mjs` file, and under any name the files that
  `main`, `bin`, `exports` and `imports` point to and those that analysed code loads by a constant name.
  Such a name is looked up as Node does it, in every `package.json` that applies to the code. If a file is
  too large to read, or one of those `package.json` files or that of a bundled package cannot be read, the
  scan is incomplete. A name that code puts together while it runs is reported, not followed, and commands written
  in another language are read as JavaScript only.
- **JavaScript or TypeScript that the parser cannot follow.** A file with syntax errors, or with
  syntax that Node or Bun can read in another way than the parser does, gets a pattern search as well
  (`code.parse_errors`, info). If it runs at install time, that is a `hooks.runs_unreadable` finding (high)
  too. So are files that hold more options for `node` or Bun, such as one with `NODE_OPTIONS` for
  `--env-file`, or a `bunfig.toml`. Code that an install script loads from outside the package is a
  `hooks.runs_external` finding (medium).
- **What an install script runs.** Files, `npm run` scripts, the commands of the package itself (`bin`) and code on
  the command line are followed from command to command, also behind shell keywords, in `$(...)`, and behind programs
  such as `timeout` that start another one. Files that the package has in `node_modules/.bin` count as commands too.
  The commands are only read, so nobody knows which of them run. A file is therefore looked for in every folder that
  the script can be in by then (`cd`, `--cwd`, `npm --prefix`), a variable stands for every value that the script
  gives it, and a copy stands for the file that it is made from. `start`, `Start-Process`, `open` and tools that
  install a package of the system, such as `dpkg -i`, run the file that they are given. If what runs cannot be known,
  as in `node $X` where nothing sets `X`, or for a file that the script itself generates, this is a
  `hooks.runs_unreadable` finding (high) and a `hooks.runs_external` one. Windows looks for programs in the current
  folder first, so a `node.cmd` or `setup.bat` of the package counts as what `node` or `setup` starts, whatever system
  the scan runs on.
- **What an installation runs in other ways.** npm runs the commands in a `binding.gyp` even without an install
  script, and install-time JavaScript starts programs. Both are followed like the commands of a script, for every
  value that the file gives to a variable. Builds and installers start other programs all the time, so a program that
  is not from the package is no finding there. What counts is a file of the package that they run, a download that is
  run, and what reads or sends secrets. A shell script that they run is judged like one that a hook runs. A Python
  file is also analysed as Python, together with the modules beside it. A Makefile is read with what it includes, and
  with all of its targets, whichever one `make` is asked for. Not followed are code that JavaScript pipes into a
  program, a command that code reads from another file, and the modules that a Perl, Ruby or PHP file loads.
- **Commands that send.** `hooks.network_fetch` is about tools for the network in either direction: `curl`, but also
  `ssh`, `openssl s_client`, `mail`, or `nslookup` for a name that the script puts together. `git push`,
  `npm publish` and the like count in code that runs by itself. Elsewhere they are what release tools do.
- **Stages.** Reading the archive is part of `acquisition`. `rules` is timed together with `risk`, so
  its `duration_ms` is 0. Stages that could not run because an earlier one failed are `skipped`.
  `audit` is `ok` when the CLI wrote the audit event (its `detail` names the event id) and `failed`
  when it could not; a report built outside the CLI leaves it `skipped`. `install` is `ok` when the
  check after the install passed, `failed` when the package manager failed, or what it installed was not what was
  scanned or could not be checked (`post_check.status` is `failed` for a mismatch and `skipped` otherwise),
  and `skipped` when nothing was installed. It is also `failed` if the scan did not verify a file, so that
  nothing could be installed.
- **Text safety.** The JSON is written with all non-ASCII characters escaped (`\u....`), so raw
  report text cannot carry terminal control sequences. The terminal view escapes control and
  bidirectional-override characters in everything that comes from a package.
