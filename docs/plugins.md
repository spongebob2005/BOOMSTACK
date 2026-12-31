# Plugins of your own

Every scan runs eight built-in plugins. You can add your own checks to them: a plugin looks at a package and
reports findings, and those count towards the risk score.

> **Only add code that you have read.** A plugin runs with your rights in every scan. It gets a process of its
> own and a time limit, and of your environment variables only the few that Python and the system need, such as
> `PATH` and `HOME`. That is not a sandbox: it can read your files and use the network.

```bash
boomstack plugin add samples/plugins/wallet_files.py   # shows what it is, then asks
boomstack plugin list
boomstack plugin remove wallet-files
```

`plugin add` reads what the file says about itself without running it. In a script, where nobody can answer, it
needs `--yes`.

## Writing one

A plugin is one Python file with a class `Plugin`:

```python
from boomstack.plugins.api import Evidence, Severity, finding


class Plugin:
    id = "has-readme"
    version = "1.0.0"
    ecosystems = {"npm"}
    summary = "Packages without a README"

    def analyse(self, context):
        if not any(f.path.lower().startswith("package/readme") for f in context.contents.files):
            yield finding(
                self,
                "missing",
                Severity.LOW,
                1.0,
                [Evidence("metadata", "files", "no README")],
                "The package has no README.",
            )
```

| Attribute | |
|---|---|
| `id` | Lowercase words joined by `-`, not the id of a built-in plugin |
| `version` | Shown in reports |
| `ecosystems` | `"npm"`, `"pypi"` or both: the ones you have tested it for. It is skipped for the others |
| `summary` | One line for `plugin list` |

These have to be written out in the class, because they are read without running the file.

`analyse` returns or yields findings. `finding(plugin, name, severity, confidence, evidence, explanation)` makes
one. `confidence` is from 0 to 1 and says how sure you are that the sign is there, not how bad it is. If the
package cannot be checked, raise `SkipPlugin("why")`.

What `context` holds:

| Field | What it is |
|---|---|
| `identity` | `name`, `version`, `ecosystem`, `registry` |
| `contents.files` | Every file: `path`, `size`, `text` (None if it was not read as text), `is_binary` |
| `contents.file_list` | For a wheel, which files do not fit its own list of them: `altered`, `unlisted`, `missing`. None for npm packages and source distributions |
| `extraction.observations` | What the analysis saw in the code: `capability`, `path`, `line`, `excerpt`, `in_script` |
| `extraction.script_files` | The paths of code that runs at the installation |
| `extraction.manifest` | The `package.json` of an npm package |
| `manifests.listed` | What the index says about the version: `dependencies`, `install_scripts`, `commands`, `sha256`. A field is None if this index does not say, as for the first three on PyPI. None for a local file |
| `manifests.packaged` | The same from each manifest in the file. There can be several, and nothing makes them agree |
| `history` | Releases, publisher, age and signed build records, and in `earlier` what the version before this one depended on. None for a local file, and if it could not be read, which leaves the scan incomplete; `context.is_local` tells the two apart |
| `now` | The time of the scan. Use it instead of the clock |

All text in it comes from the package and can be hostile. Never run it, and beware of regular expressions
that take very long on a prepared text.

`boomstack.plugins.api` also has `Capability`, `Observation`, `SkipPlugin`, and `evidence_of(observation)`.
Import nothing else from `boomstack`: the rest can change at any time. Other libraries work if they are installed
beside BOOM STACK.

[`samples/plugins/wallet_files.py`](../samples/plugins/wallet_files.py) is a complete example.

## How it counts

A finding adds `weight(severity) x confidence`, with the weights in `src/boomstack/defaults.toml`. With those,
one `HIGH` finding with a confidence of 0.8 gives 0.44, which is a Warn by itself.

- All signals of a plugin are in one family, `x_` and its id: `x_has_readme.missing`. Only its strongest
  finding counts, however many there are.
- It can raise the risk but never lower it, and it cannot make one of the built-in rules fire.
- A [policy file](../README.md#packages-in-a-policy-file) can use its signals like any other, in a rule or an
  exception.

## If it fails

| | Optional (the default) | `--mandatory` |
|---|---|---|
| It fails, or takes more than `limits.plugin_timeout_s` (30 s) | The report says so, and the scan goes on | The scan is incomplete, which is a Warn at least |
| It does not cover the ecosystem, or skips the package | The report says so | The same |
| It has more than 20 findings with the same signal and severity | The most certain are listed, and the report says so. More of them would not change the decision | The same |
| It has more than 50 different signals | The strongest count, and the scan is incomplete | The same |

Whoever makes a package can try to make a plugin fail, for example with files that take it very long. Use
`--mandatory` for a check that you rely on. It stays mandatory when you add a new version of it, unless you add
that with `--optional`. Rather than one finding for each of many files, report one with a
few of them as evidence; 10 pieces of evidence are kept.

`limits.plugin_timeout_s` can be changed in a file for `--config`.

## What is kept

`~/.boomstack/plugins/` holds a copy of the file, and the list of the plugins with their sha256. A later change to
your own file has no effect until you add it again. Before a scan the copy is compared with its sha256. If it
was changed or is gone, there is no scan (exit code 2) until you add the plugin again or remove it. This finds
accidents, not an attacker who can already write to your home folder.

The report and the audit log name each plugin with its version and sha256.
`install npm`, `install pip` and `install bun` run the plugins for every package that would be installed.
