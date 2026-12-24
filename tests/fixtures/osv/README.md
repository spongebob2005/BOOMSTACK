# Recorded OSV answers

Answers of the OSV query API (`POST https://api.osv.dev/v1/query`), saved byte for byte so
the known-malicious lookup can be tested without the network: those for npm on 2026-12-10, those for
PyPI on 2026-12-24. Each file is the answer for one name and version, named `<name>-<version>.json`,
with `pypi-` in front for PyPI.

| File | What it shows |
|---|---|
| `crossenv-1.0.0.json` | Malware known only through a GitHub advisory tagged CWE-506 |
| `flatmap-stream-0.1.1.json` | Malware with an OpenSSF `MAL-` record and two GitHub advisories |
| `lodash-4.17.15.json` | Ordinary vulnerabilities, none of them malware |
| `express-5.2.1.json` | No advisories (OSV answers `{}`) |
| `pypi-num2words-0.5.15.json` | A release from a stolen account, with an OpenSSF `MAL-` record |
| `pypi-ultralytics-8.3.41.json` | A malicious release that only the wording of the advisory gives away |

The files hold advisory text and links only, never package code. The advisories come from the
GitHub Advisory Database (CC BY 4.0), the PyPI Advisory Database (CC BY 4.0) and the OpenSSF
malicious-packages repository (Apache 2.0), as served by OSV.
