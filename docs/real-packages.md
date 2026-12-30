# Real packages from npm and PyPI

> **Not an evaluation.** The packages below were chosen because many projects use them, and several rules
> were corrected while looking at their results. The counts say what these files look like to the scanner.
> They are not a detection rate, precision or false-positive rate, and other packages can give other
> results. The weights and thresholds are uncalibrated placeholders. [Accuracy of the package
> scanner](evaluation.md) has measured rates, for an earlier state of the checks.

On 30 December 2026 the newest version of each package was scanned with the default policy, on Windows with
Python 3.12. The history of the project was looked at, the lookup of known malicious versions was left out.
Nothing was installed, built or run.

| | Allow | Warn | Block |
|---|---|---|---|
| npm: the 430 names of the built-in list of popular packages | 422 | 8 | 0 |
| npm: 95 known packages with an install script (9 of them are also in the first row) | 36 | 54 | 5 |
| PyPI: the first 240 names of the built-in list of popular projects | 235 | 5 | 0 |
| PyPI: 94 source distributions | 40 | 41 | 13 |

The source distributions are no average either: many were chosen because an earlier version of the scanner had
warned about them. `install pip` never uses one. They are scanned if a project has no wheel for the Python in
use, or if you name such a file.

## npm

An install script is the usual way in for malicious npm packages, so one that starts programs or downloads
something gets a warning, whoever wrote it. That is true of most honest ones too:

| Decision | Packages | What is reported |
|---|---|---|
| Warn | `esbuild`, `cypress`, `node-sass`, and among the packages with an install script also `@swc/core`, `bun`, `deno`, `pnpm`, `yarn`, `lefthook`, `chromedriver` and others | The script starts programs, or downloads the build for the system |
| Warn | `canvas` and other packages with native code, such as `java`, `lzma-native` and `node-rdkafka` | npm builds them with `node-gyp`, and their `binding.gyp` starts scripts of the package. `node-rdkafka` also downloads libraries for Windows, without checking the certificate of the server |
| Warn | `aws-sdk`, `core-js` | The script only prints a message. It counts together with ordinary signs in the rest of the code |
| Warn | `next`, `@prisma/client` | Incomplete scan: more JavaScript than the scanner reads (60 MB, `max_code_total_mb`) |
| Block | `nx` | Its install script loads much of the tool, with code that is registered as text when it runs (`install_hook_runs_obfuscated_js`) |
| Block | `snyk` | Its install script loads bundled libraries that build functions from text, by the same rule. Its entry in the registry also names dependencies that the file does not (`manifest.dependencies_differ`), which is true |
| Block | `netlify-cli` | Its install script loads the whole tool. One file has a list of files that an upload leaves out, such as `.git-credentials`, and uses the network (`install_or_startup_sends_secrets`) |
| Block | `gatsby`, `gatsby-cli` | An install script that can use the network, a new publisher and a new dependency at the same time. Each is true, and together they pass the threshold |

The blocked packages are not known to be malicious. The rules stay as they are, because an exception for "a
list of files to leave out" or "a tool that loads itself" is easy to copy for an attacker. After reading the
reasons, a team can waive a signal for one exact version with an
[exception in a policy file](../README.md#packages-in-a-policy-file).

Install scripts are only a risk if they run. `boomstack install` never runs them, for any package.

## PyPI

| File | Score | What is reported |
|---|---|---|
| `coverage`, `setuptools` | 0.66 | A `.pth` file, see [below](#why-harmless-packages-get-a-warning) |
| `numpy` | 0.60 | A test with stored pickles, see [below](#installs-with-everything-they-add) |
| `execnet` | 0.59 | It runs code that it receives, which is its purpose |
| `uvloop` (no wheel for Windows, so its source distribution) | 0.69 | The build runs shell scripts that cannot be followed, and one file is too large to read |

Code that uses secrets as soon as it is imported is a warning (`secrets.at_import`). `databricks-sdk`, `s3cmd`,
`skypilot` and `wandb` get it, because they look for a login or collect the environment variables when they are
loaded. That is what they are for, and it looks the same in a package that steals. So do `web3`, which names the
folder of an Ethereum client, and the source distribution of `gradio`, for a test with the address that gives
cloud machines their keys.

Of the source distributions, these are blocked:

| Source distribution | What is reported |
|---|---|
| `huggingface-hub`, `snowflake-connector-python` | The build reads the project's description, which tells people to install a tool with `curl ... \| sh`. The scanner cannot tell that nothing runs this text |
| `future`, `gsutil`, `salt`, `twisted`, `litellm`, `newrelic`, `wandb` | The build imports the package, or can, and with it code that uses the network and goes through all environment variables or names places with logins (`install_or_startup_sends_secrets`) |
| `gevent`, `versioneer` | The build can reach a file that has an encoded text and runs strings as code (`build_runs_hidden_code`). For `versioneer` this is a packed copy of the tool itself |
| `pycrypto` | Several signs that add up. Some of its code is for Python 2 and could only be searched for patterns |
| `ansible` | More files than the scanner reads, and examples in the documentation with an address that collects what is sent to it (`net.capture_address`) |

## Installs with everything they add

This part and the next are from 25 and 26 December 2026, with an earlier state of the checks.

`install pip` scans every package that pip would add, and one Warn holds up the whole install. On
26 December 2026, pip 26.3 was asked what each of the 200 most downloaded projects on PyPI adds to an empty
environment (Windows, Python 3.12), and each of those files was scanned as in an install, lookups included.
Nothing was installed.

| | Allow | Warn | Block | Refused |
|---|---|---|---|---|
| Files | 208 | 5 | 0 | |
| Installs | 186 | 13 | 0 | 1 |

`uvloop` is refused because it has no wheel for Windows. No scan was incomplete. The five files:

| Wheel | Score | Installs with a Warn | What is reported |
|---|---|---|---|
| `numpy` 2.5.5 | 0.60 | `numpy`, `contourpy`, `matplotlib`, `pandas`, `pymupdf`, `scikit-learn`, `scipy` | A test file, `_core/tests/test_multiarray.py`, has stored pickles and also runs strings as code (`encoded_eval_same_file`). So does code that runs expressions after rewriting them, in `f2py/crackfortran.py` and another test |
| `coverage` 7.18.0 | 0.66 | `coverage`, `pytest-cov` | A `.pth` file, see below |
| `execnet` 2.1.2 | 0.59 | `execnet`, `pytest-xdist` | It runs code that it receives over a connection (`code.remote_code`), which is its purpose |
| `pywin32` 312 | 0.43 | `mcp` | A `.pth` file that runs code whenever Python starts |
| `setuptools` 84.2.1 | 0.66 | `setuptools` | A `.pth` file, see below |

The Warn for `numpy` is a false alarm: its pickles only make small objects of its own classes, and the
expressions are sizes and test values. It stays, because the scanner cannot tell those pickles from others of
the same kind with code stored in them as numbers, and a command is short. After reading the reasons, accept such a Warn at the prompt or with `--yes-warn`, or
waive the signal (here `obf.base64_payload`) for that one version with an
[exception in a policy file](../README.md#packages-in-a-policy-file).

## Why harmless packages get a warning

The table is about source distributions, unless it says otherwise. None of these packages is known to be malicious. A warning here is either a false alarm or a true
statement about something harmless, and the scanner cannot tell which.

| What is reported | Packages | What it is |
|---|---|---|
| Code that runs at the build uses the network (`build_or_startup_uses_network`) | `celery`, `coverage`, `cython`, `django`, `future`, `gevent`, `ipython`, `mypy`, `poetry-core`, `psutil`, `setuptools`, `twisted` | `setup.py` or the build backend imports modules of the package, often to read the version, and some of those can use the network for the package's own work |
| The same | `lxml`, `nose`, `pynacl` | True: the build scripts can download libraries, `distribute` or two files of GNU `config` |
| Code that runs at the build names a file that Python runs whenever it starts (`build_names_startup_file`) | `coverage`, `nose`, `poetry-core` | `coverage` and `poetry-core` can write `.pth` files for the projects they are used on, and the build imports that code without using it for this. For `nose` it is true: its build script writes one if it installs `distribute` |
| Code that runs whenever Python starts (`build_or_startup_uses_network`) | wheels of `coverage`, `setuptools` | True that they start with Python: both bring a `.pth` file. `coverage` measures other programs that way, and `setuptools` stands in for `distutils`. Modules that they lead to can use the network |
| An encoded text in a file that also runs strings as code (`encoded_eval_same_file`) | `attrs`, `kombu`, `twisted` | Tests with stored data: pickled objects, a message, a certificate |
| Several ordinary signs at the build that add up | `charset_normalizer`, `fonttools`, `six`, `sympy` | The build starts a program such as `git` or imports the package, and that code also runs strings or loads modules, for reasons of its own |
| Modules in an archive (`code.archived`) | `astroid`, `distlib`, `jinja2` | Small zip files that the tests load modules from |
| An encoding that is not read (`code.unread_encoding`), and an incomplete scan | `astroid`, `pylint` | Files that are broken on purpose, to test how the tool handles them |
| A build that runs something unreadable (`hooks.runs_unreadable`) | `pynacl`, `pyyaml` | Shell scripts of `libsodium`, and a compiled file that was packed along with its source |
| Addresses and paths of sensitive files (`net.ip_literal`, `fs.sensitive_path`) | `gevent`, `twisted` | Test addresses such as 8.8.8.8, and code that reads `/etc/hosts` or SSH keys because that is its task |

The check for look-alike names has false alarms of its own: it reports 172 of the 15,000 most downloaded
names on PyPI, 16 of them among the first 5,000. `adbutils`, for example, is one letter away from
`dbutils`.

## Large packages

Analysing Python takes about 4 seconds per megabyte of code. Measured on a laptop with Python 3.12, one
file at a time, without the download:

| Wheel | Python code | Time | Memory at most |
|---|---|---|---|
| `pandas` 3.1.2 | 23 MB | 92 s | 0.4 GB |
| `transformers` 5.27.1 | 53 MB | 178 s | 0.9 GB |
| `torch` 2.16.0 | 55 MB | 232 s | 1.1 GB |

A scan ends after 300 seconds and 5 more for every megabyte of Python code, so that a slower computer can
finish a large package too. The scanner reads at most 60 MB of code (`max_code_total_mb` in
`src/boomstack/defaults.toml`), which makes 600 seconds the longest. A package with more, such as `kubernetes` (70 MB) or
`google-cloud-aiplatform` (87 MB), gets an incomplete scan and with that a warning. The same happens to a
smaller one on a computer that is too slow for it.
