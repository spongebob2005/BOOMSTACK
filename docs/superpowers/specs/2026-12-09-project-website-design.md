# BOOM STACK project website: design

Date: 2026-12-09. Branch: `feat/landing-page` (PR #5, open). Folder: `web/`.

## Intent

`web/` is currently one "product vision" page with sample data, a "Built for 11 December" list and a
"Planned" list. The owner wants a real website for the project instead: it describes only what
BOOM STACK is and does today, with no dates, roadmap or demo framing. It keeps the same technology
and is built and reviewed with the owner's installed frontend skills.

## Goals

- A small multi-page site that reads like a real open-source tool's website: what it is, how to
  install it, how to use every working command, how to write a policy, how to read a report.
- Every statement matches the code on `main`. Where the code and the README disagree, the code wins.
- Keep the strongest part of the current page: the pipeline drawn from a real report, with the
  package riding to the gate (anime.js).
- A report viewer anyone can use with their own `--json-out` file, read locally and never uploaded.
  It shows every section of `boomstack.report/v1`, not a selection.
- A full, readable reference for the `boomstack.report/v1` format (contract sections 6.1 to 6.9),
  so someone can write their own tool that reads the reports.
- Works from disk (`file://`), from `python -m http.server`, and from any static host.

## Non-goals

- No deployment setup (GitHub Pages workflow, domain). The site only has to be host-ready.
- No changes to the Python code, README or `docs/report-v1.md`.
- No search, no blog, no analytics, no cookie banner, no forms.

## Anti-goals (a failure even if it works)

- Describing anything that is not built: the install gate, the decision audit log, Shadow AI,
  PyPI or Cargo scanning, dependency-tree scanning, the ML model. No dates and no roadmap.
- Implying `boomstack install` checks a package. It does not.
- Fabricated data presented as real. Every report shown is real `boomstack scan` output.
- Loading any script, style or font from another site except the two Google Fonts (as today).
- Using `innerHTML` (or anything like it) for report text.
- Motion on everything. Only the moments named below move.
- Any Claude attribution in commits, PR text or the site.

## Constraints (unchanged stack)

- Static HTML, CSS and plain JavaScript. No build step, no framework, no npm dependencies.
- anime.js 5.0.1, vendored in `web/vendor/` with its licence (already there).
- The CSP in every page: `default-src 'none'; script-src 'self' file:; style-src 'self' file:
  https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' file:;
  base-uri 'none'; form-action 'none'`. No inline scripts, no style attributes: styles set from
  JS go through the CSSOM (`style.setProperty`).
- Package-derived text is untrusted: text nodes only (`el()` in the current `app.js`), and only
  values from fixed lists become classes or data attributes.
- Report compatibility (contract 6.9): unknown fields ignored, unknown enum values shown as a grey
  badge with their own word, band `unknown` never shown as safe.
- Colour tokens from the design doc, section 7 (`docs/report-v1.md`), meeting WCAG AA.

## Approaches

- **A. A small multi-page site (chosen by the owner).** Real HTML pages sharing a header and footer.
  Works without JavaScript, every page is linkable, and the docs get room. Cost: the header and
  footer are repeated in each page, because there is no build step.
- B. One long page plus a report viewer page. Less to maintain, but the reference content is
  buried in one scroll and cannot be linked well.
- C. One HTML file with JavaScript switching "pages". Blank without JavaScript, needs history
  handling, and gains nothing here.

## The site

Six pages, same header (logo, nav with `aria-current="page"`, theme toggle) and footer.

| Page | Purpose | Content (all from `main`) |
|---|---|---|
| `index.html` Home | Say what it is and show it working | Hero: "Check an npm package before you install it." plus a one-paragraph lede and `boomstack scan` command. The pipeline track with the sample picker and the crate ride. "What it checks": the four built-in plugins (install hooks, code behaviour, typosquatting, metadata anomalies) and what each looks for. "How it decides": risk score s = max(s_rule, s_plugin), bands, default policy actions, with t1/t2 stated as uncalibrated placeholders. A short "Scan, then install" workflow. Links to Getting started and the viewer. |
| `start.html` Getting started | From nothing to a first verdict | Requirements (Python 3.11+, git). Install from source: `git clone`, `python -m pip install -e .`, `boomstack --version`. First scan of a registry package and of a local `.tgz`. How to read the text output and the exit code. Writing the JSON report with `--json-out` and opening it in the viewer. Using it in CI (`--ci`, `CI=true`, exit codes). |
| `commands.html` Commands | Reference | `scan` with every option (`--json`, `--json-out`, `--ci`, `--policy`, `--config`) and the target forms (name, name@version, name@tag, local `.tgz`). Exit codes 0 to 4 as `scan` returns them. `install npm` and `install pip`: looks up the package's registry metadata, appends the request to `~/.boomstack/events.log`, dry-run by default; `--execute` runs npm or pip and does not check the package, so scan first. The placeholder commands (`ai audit`, `plugin`) are left out. |
| `policy.html` Policies | Write and use a policy | How rules work (in order, first match decides; `when` on band, signal or `complete`; actions allow, warn, block, or per mode). The default policy, shown in full. Exceptions: exact package version, waived signals, reason, expiry; what can never be waived (archive, integrity and analysis findings). CI mode. The config file: thresholds and limits are placeholders, changed in an override file passed with `--config`. |
| `report.html` Report viewer | Read a report | The sample picker, "Open a report file", the pipeline strip and the inspection record. The record covers every v1 section (see "Viewer coverage" below). Each part of the record links to its section on the format page. |
| `format.html` Report format | Reference for `boomstack.report/v1` | The whole contract as readable tables, one section per part of the report (see "Format page" below). |

### Format page (`format.html`)

Built from contract sections 6.1 to 6.9 in `docs/report-v1.md`, checked against `src/boomstack/report.py`.

- How to get a report: `boomstack scan <target> --json` (to standard output) or `--json-out FILE`.
  One JSON object, UTF-8, snake_case keys.
- One section per part, each with a field table (field, type, meaning) and the matching excerpt from
  a real report: top level (6.1), `package` (6.2), `stages` with the twelve fixed ids in order and
  the five statuses (6.3), `plugins`, `features`, `findings` and `evidence` (6.4), `risk` (6.5),
  `decision` including how a Warn becomes `effective_action` (6.6), `install` (6.7), `limitations`,
  exit codes (6.8).
- Where the contract and today's code differ, the page says what happens today: `install` is always
  `null` because `scan` never installs; `scan` returns exit codes 0 to 4, never 5; only `scan`
  writes reports (the contract's `install npm ... --json` does not exist).
- "Reading reports safely" (6.9): changes inside v1 are additive only; ignore unknown fields; show
  unknown enum values generically; a rename or removal means v2; package-derived text is
  attacker-controlled, so insert it as text, never as HTML; thresholds are uncalibrated
  placeholders, so a score is not a probability; `unknown` is never safe.
- The full sample report (`samples/report-v1.sample.json`) in a collapsible block, and a link to
  `docs/report-v1.md` on GitHub as the source of truth.
- A section list down the side on wide screens (sticky, with the current section marked); on
  phones it becomes a list at the top.

### Viewer coverage

The inspection record shows every v1 section, with values from fixed lists only becoming
classes or attributes:

- Head: package, verdict (`effective_action`), the policy's `action` when it differs, `rule_id`,
  `policy_version`, `policy_source`, `exception_id`, `confirmed_by_user`, `mode`, `command`,
  `generated_at`, `tool.version`, `duration_ms`, `exit_code` with its meaning.
- Risk: score on the gauge with `medium`, `t1`, `t2` and `calibrated`; `band`; `complete` and
  `incomplete_reasons`; `components`; `aggregation`; `ml.reason`; `reasons`; `family_scores`;
  `rules_fired`.
- Findings: severity, `signal_id`, `family`, `plugin_id`, `confidence`, `contribution`, `counted`,
  `suppressed_by`, `in_script`, explanation, and every evidence item (`kind`, `location`, `excerpt`),
  not only the first.
- Checks: the `plugins` list with status, duration and error.
- Package: every 6.2 field, including `tarball_url`, `integrity_source`, `size_bytes`, `file_count`.
- Pipeline: every stage's `detail` and `duration_ms` (in the record, not only as a tooltip).
- Features: `features.schema`, `extractor_version` and the values that are true or non-zero,
  in a collapsible list.
- Install (when not null), limitations ("Not checked"), and the raw JSON.

### Text output

Getting started shows the real terminal output of `boomstack scan` for one sample next to the
same run's JSON, so readers see how the printed summary maps to the report fields.

### Everything from the owner's plan ("suggestions for the repo owner")

Included, as facts about the project today:

- Report format section: every top-level and nested field, exit codes, the four display rules,
  the colour tokens and severity colours, the suggested layout (verdict badge, gauge with t1/t2 on a
  fixed scale, pipeline strip, findings table with file:line evidence, rules fired, "Not checked").
- Agreed technical decisions, on Home ("Under the hood") and Getting started: Python 3.11+;
  `scan` alongside `install npm`; t1 = 0.40, t2 = 0.75, medium 0.20 as uncalibrated placeholders;
  s = max(s_rule, s_plugin) with the ML term off; tree-sitter JavaScript parsing that ignores
  comments and strings; TOML for config and policy; tarballs read in memory, never extracted;
  pip metadata only; harmless test packages built at test time with 192.0.2.x addresses; version
  read from package metadata.
- Setup steps: venv, `python -m pip install -e ".[dev]"`, `pytest -q`, `boomstack --version`, and
  "always work inside the venv".
- Landing page review items: real command names, `expresz` (never the real `expres`), reserved
  hosts, no unverified figures, results that match the CLI, npm only for scanning, no mock buttons,
  the five real policy rules, "View JSON" with a real report, the pipeline strip with the
  integrity and "read in memory" details, the purple unknown state.

Left out on purpose (the owner asked for the project only): dates, "Today vs planned", the
"Product vision" badge, the install gate and decision audit log (not built), Shadow AI, dashboard
items, the bug list, README fixes, licence, branch ownership and merge workflow.

### Sample reports

Four real `boomstack scan` reports, regenerated from `main` when the site is built:
`bs-fixture-install-remote` (Block), `expresz` (Warn: one edit from express), `bs-fixture-bomb`
(scan could not finish, band unknown) and `express@5.2.1` from the registry (Allow). The express
report no longer has the made-up `install` section. They are labelled as example scans of harmless
test packages and a real public package, never as live data.

### Motion (anime.js)

Only these move. Everything else uses at most CSS colour transitions and a 0.97 press scale.

1. Home and viewer: the crate rides the belt to the gate (current implementation).
2. Viewer: the inspection record rises in, the verdict lands, the needle sweeps (current implementation).
3. Home: one load sequence for the hero (current implementation).
4. Copy buttons on command blocks: an icon swap to a check for feedback (CSS transition, no anime.js).

Reduced motion shows final states with short fades. Without anime.js everything still works.

### Code layout

```
web/
  index.html start.html commands.html policy.html report.html format.html
  styles.css            tokens, base, header/footer, page layouts, components
  theme.js              (unchanged) theme before paint
  js/common.js          theme toggle, copy buttons, nav state
  js/report-view.js     el(), validation, track + record rendering, motion (from app.js)
  js/home.js            home page: picker + track only
  js/viewer.js          report page: picker, file input, track + record
  js/format.js          format page: section list state (the page reads fine without it)
  reports.js            the four sample reports
  vendor/               anime.js + licence
  favicon.svg  README.md
```

`app.js` is split into these; behaviour and security rules carry over unchanged.

## How the owner's frontend skills are used

- frontend-design and design-taste-frontend: visual direction and layout plan before building.
  The identity (navy lane, orange accent, Bricolage Grotesque with IBM Plex Mono, the logo's gate)
  carries over; docs pages get a calm, readable layout.
- better-writing: every page's copy (plain, active, from the user's side, no marketing filler).
- better-layout, better-typography, better-colors, better-ui: page grids, the type scale and
  measure, contrast checks for every token pair, radii and borders.
- better-accessibility: keyboard, focus, landmarks, headings, skip link, names, WCAG 2.2 AA.
- animate, better-motion, choreograph, emil-design-eng: the motion moments above, and nothing more.
- mobile-native and fix-layout-shift: phone behaviour, tap targets, no shifts on load.
- break-ui: stress the viewer with worst-case reports (long names, many findings, odd values).
- better-interface, web-design-guidelines, review-animations: final review of the whole site.

Skills that do not apply to a static, non-React site (React, Expo, Sonner, Remotion, Vercel
deployment, gestures, faux product UI) are not used.

## Testing

- Playwright on every page at 1280 and 390 wide, both themes, with and without reduced motion;
  no console errors; no horizontal overflow.
- The hostile report test (HTML and script in package text, unknown enums) on the viewer.
- Field coverage: a script lists every key in the sample report and checks that the viewer shows
  each one and the format page documents each one.
- Every internal link resolves; every page works over `http://` and has the same CSP.
- The sample reports match a fresh `boomstack scan` on `main`.

## Left to the builder

Exact copy within the rules above, visual details, the order of sections inside a page, and the
wording of the README in `web/`.
