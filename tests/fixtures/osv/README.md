# Recorded OSV answers

Answers of the OSV query API (`POST https://api.osv.dev/v1/query`), saved byte for byte on
2026-12-10 so the known-malicious lookup can be tested without the network. Each file is the answer
for one npm name and version, named `<name>-<version>.json`.

| File | What it shows |
|---|---|
| `crossenv-1.0.0.json` | Malware known only through a GitHub advisory tagged CWE-506 |
| `flatmap-stream-0.1.1.json` | Malware with an OpenSSF `MAL-` record and two GitHub advisories |
| `lodash-4.17.15.json` | Ordinary vulnerabilities, none of them malware |
| `express-5.2.1.json` | No advisories (OSV answers `{}`) |

The files hold advisory text and links only, never package code. The advisories come from the
GitHub Advisory Database (CC BY 4.0) and the OpenSSF malicious-packages repository (Apache 2.0),
as served by OSV.
