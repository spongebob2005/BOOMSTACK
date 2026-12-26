# Real packages from PyPI

> **Not an evaluation.** The packages below were chosen by hand because many projects use them, and
> several rules were corrected while looking at their results. The counts say what these files look like
> to the scanner. They are not a detection rate, precision or false-positive rate, and other packages can
> give other results. The weights and thresholds are uncalibrated placeholders.

## Single files

On 25 December 2026, the code of 278 files of 140 widely used projects was analysed: 140 wheels and 138
source distributions, each the newest at the time. Nothing was installed, built or run. The table counts
the decision that the default policy gives for what is in the file. The lookups that need the network
(known-malicious versions, the project's history) were left out.

| | Allow | Warn | Block |
|---|---|---|---|
| Wheels | 137 | 3 | 0 |
| Source distributions | 112 | 26 | 0 |

No file made the scanner fail. The three wheels are `coverage`, `setuptools` and `twisted`. Source
distributions warn more often for two reasons: building one runs its code, and most of them bring their
tests, which contain what tests need, such as broken files and archives.

## Installs with everything they add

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

None of these packages is known to be malicious. A warning here is either a false alarm or a true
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
