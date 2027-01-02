# BOOM STACK website

Three pages, built with Vite, React, Tailwind and GSAP:

- **`index.html`**, the project page. A package rides a conveyor through BOOM STACK's checks as
  you scroll, and the verdict is stamped at the gate. Below that: how a package is checked, how the
  verdict is decided, the install gate, every outcome from real runs, the exit codes and what BOOM
  STACK does not do yet.
- **`report.html`**, the report viewer. It shows any `boomstack.report/v1` report as an
  inspection record, every field included. Pick one of the seven example reports, or open a report
  of your own (the file `boomstack scan` or `boomstack install` writes with `--json-out FILE`). The
  file is read in the browser and never sent anywhere.
- **`dashboard-demo.html`**, the [dashboard](../docs/dashboard.md) with example data. It is the same view
  (`src/pages/dashboard/Dashboard.tsx`) that the dashboard's server shows after a login, but it gets its
  events from `src/pages/dashboard-demo/example.ts` and asks no server. The events are made up; the scores of
  packages are from real scans.

## Run it

Needs Node 20.19 or later (or 22.12 or later).

```
cd web
npm install
npm run dev
```

Then open the address Vite prints (<http://localhost:5173>). Edits reload in place.

## Build and preview

```
npm run build      # type-check, lint, build into dist/, then check dist/ (see below)
npm run preview    # serve dist/ at http://localhost:4173
```

## Test

```
npm test           # unit tests (Vitest): the conveyor model, verdict words, report checks
npm run e2e        # browser tests (Playwright): builds, serves and drives all three pages
```

The browser tests run in Chromium (`npx playwright install chromium` once). They cover the scroll
ride and its verdicts, reduced motion, phone widths and 44px touch targets, 320px and 200% zoom
reflow, every field of every example report, hostile and broken report files, keyboard focus and
the screen-reader announcements.

## The example reports

`src/samples/` holds seven reports, each unedited `--json-out` output from the code in this
repository: four runs on harmless handmade test packages and three on `express@5.2.1`. To make them
again after the report format or the scoring changes:

```
web/tools/make-samples.sh
node web/tools/fields.mjs     # then update tools/fields.json, the list of fields the viewer must show
```

The script needs the project installed in `.venv` (`python -m pip install -e ".[dev]"`), npm and
access to registry.npmjs.org. Its last run really installs `express@5.2.1` into a throwaway folder.

## Safety rules

A report holds text from the package it describes, so the viewer treats every string in it as
untrusted:

- **Text only.** Report text is rendered as text, never parsed as HTML. ESLint refuses
  `dangerouslySetInnerHTML`, `innerHTML` and `outerHTML` anywhere in `src/`.
- **Nothing from elsewhere.** Every built page carries a Content-Security-Policy that allows
  scripts, styles, fonts and images from the site itself only, and no inline scripts.
- **Checked on every build.** `tools/check-dist.mjs` fails the build if a page lacks the policy, a
  script can parse HTML from a string, or anything links to a site other than the project's GitHub
  repository and the npm registry.
- **Long and odd text stays in its box.** Package text wraps anywhere (`.untrusted`) and
  bidirectional excerpts are isolated, so a hostile name cannot push the page sideways or reorder
  the text around it.

## Colour contrast

Measured in the rendered pages (WCAG 2.2: 4.5:1 for text, 3:1 for large text, focus rings and
graphics). Every pair passes.

| Text or element | Colours | Ratio | Needs |
| --- | --- | --- | --- |
| Body text on the floor | `#eef3f8` on `#0c1a2b` | 15.70 | 4.5 |
| Secondary text (fog) on the floor | `#93a4ba` on `#0c1a2b` | 6.89 | 4.5 |
| Secondary text in the footer | `#93a4ba` on `#0b1220` | 7.36 | 4.5 |
| Body text on paper | `#0b1220` on `#eef1f4` | 16.52 | 4.5 |
| Secondary text (ink-soft) on paper | `#46546a` on `#eef1f4` | 6.77 | 4.5 |
| Secondary text on a paper card | `#46546a` on `#e7ecf0` | 6.44 | 4.5 |
| Note text on paper shade | `#0b1220` on `#e2e7ed` | 15.06 | 4.5 |
| Primary button | `#0b1220` on `#ff5a1f` | 6.00 | 4.5 |
| Copy button | `#eef3f8` on `#2a3d55` | 9.92 | 4.5 |
| Copy button, hover | `#eef3f8` on `#50667f` | 5.30 | 4.5 |
| Signal tag | `#eef1f4` on `#0b1220` | 16.52 | 4.5 |
| Allow on paper | `#15703a` on `#eef1f4` | 5.43 | 4.5 |
| Warn on paper | `#8a4b06` on `#eef1f4` | 6.00 | 4.5 |
| Warn on a paper card | `#8a4b06` on `#e7ecf0` | 5.70 | 4.5 |
| Block on paper | `#b3181f` on `#eef1f4` | 6.04 | 4.5 |
| Unknown on paper | `#6d28d9` on `#eef1f4` | 6.27 | 4.5 |
| High severity on paper | `#b23a0a` on `#eef1f4` | 5.29 | 4.5 |
| High severity on a paper card | `#b23a0a` on `#e7ecf0` | 5.03 | 4.5 |
| Allow on the floor | `#3ecf8e` on `#0c1a2b` | 8.78 | 4.5 |
| Warn on the floor | `#f5b400` on `#0c1a2b` | 9.52 | 4.5 |
| Block stamp on the floor (large) | `#ff6b6b` on `#0c1a2b` | 6.32 | 3 |
| Focus ring on the floor | `#ff5a1f` on `#0c1a2b` | 5.62 | 3 |
| Focus ring on paper | `#b3181f` on `#eef1f4` | 6.04 | 3 |
| Focus ring on paper shade | `#b3181f` on `#e2e7ed` | 5.51 | 3 |
| Gauge needle on paper | `#0b1220` on `#eef1f4` | 16.52 | 3 |

Verdicts never rely on colour alone: each one is also written as a word (Allow, Warn, Block,
Unknown). Change a colour in `src/styles.css`, and measure its pairs again.

## Deploy

`npm run build` writes a self-contained static site to `web/dist/`, with relative links. Serve that
folder from any static host (GitHub Pages, Netlify, Vercel, an S3 bucket, `python -m http.server`).
Nothing needs a server: no API, no cookies, no analytics.
