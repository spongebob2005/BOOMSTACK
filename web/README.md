# BOOM STACK landing page

A static page, no build step: open `index.html` in a browser, or serve the folder:

```
python -m http.server 8000 --directory web
```

then visit <http://localhost:8000>.

## What it shows

- **The pipeline** (the paper's Figure 1), drawn from the selected report's `stages[]`. The package
  travels to the gate at Policy; a Block closes the gate.
- **A report sheet** for one `boomstack.report/v1` report: the verdict from
  `decision.effective_action`, the risk score on a scale with t1 and t2 marked as placeholders,
  the findings with their evidence, the rules that fired, the package and its hash check, the
  install (when there is one), the "Not checked" panel from `limitations[]`, and the raw JSON.
- **Today and planned**, the CLI commands and the exit codes.

Every screen carries the "Product vision, sample data" bar.

## Motion

Animation uses [anime.js](https://animejs.com/) 5.0.1 (MIT), bundled as `vendor/anime.umd.min.js`
with its licence in `vendor/anime.LICENSE.md`. It is a local file, so the page still loads no
script from another site. It came from the npm tarball `animejs-5.0.1.tgz`, checked against the
registry's sha512 integrity hash. To update it, run `npm pack animejs@<version> --ignore-scripts`,
check the hash and copy `dist/bundles/anime.umd.min.js`.

Two moments move, and nothing else does:

- **The ride.** When a package is picked, the crate rides the belt station by station. It pauses
  at stations that checked it, rolls past skipped ones, and stops at the gate. On a Block a
  barrier drops and the crate bounces back; an allowed install rolls on to Install gate.
- **The record.** When the inspection record scrolls into view, its parts rise in turn, the verdict
  lands like a stamp, and the needle sweeps up to the score.

With reduced motion the page shows the final state at once and keeps only short fades. Without
anime.js (the file missing or blocked) the page still works and shows the final state.

## The sample reports

`reports.js` holds four reports. They are a script rather than `.json` files so the page also works
when opened from disk (browsers refuse to `fetch` local files).

| Sample | Where it comes from |
|---|---|
| Install script runs a download | `boomstack scan ./fixtures/bs-fixture-install-remote-1.0.0.tgz` |
| Name one edit from express | `boomstack scan ./fixtures/expresz-1.0.0.tgz` |
| Scan that could not finish | `boomstack scan ./fixtures/bs-fixture-bomb-1.0.0.tgz` |
| express 5.2.1, allowed and installed | `boomstack scan express@5.2.1`; the `install` section is illustrative until the install gate lands |

The fixtures are the harmless test packages built by `python -m tests.fixtures.build_fixtures`
(scanner branch). To refresh a sample, run the scan with `--json-out` and paste the JSON into the
matching `report` in `reports.js`. Visitors can also open their own report with "Open a report file";
it is read in the browser and never uploaded.

## Rules this page keeps

- **Package text is untrusted.** Names, excerpts, explanations and locations can be written by a
  malicious package's author. `app.js` inserts every value as text (`textContent`, through `el()`),
  never as HTML, and only fixed lists of values become class names. The Content-Security-Policy
  in `index.html` blocks inline and third-party scripts as a second line of defence.
- **Unknown values are shown, not dropped.** A new `signal_id`, severity or stage status appears
  as a grey badge with its own word; unknown fields are ignored (contract section 6.9).
- **Unknown is never safe.** A scan that did not finish (band `unknown`) is marked in purple
  with the reasons it is incomplete.
- **Scores are not probabilities.** The thresholds are labelled placeholders wherever they appear.
- **Colours** are the tokens from the design doc: every verdict colour meets WCAG AA for normal
  text in both themes, and every badge also carries its word.
