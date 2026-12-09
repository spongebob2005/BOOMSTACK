# BOOM STACK project website Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn `web/` from one demo page into a six-page website that documents and shows only what BOOM STACK does today.

**Architecture:** Plain HTML pages that share one stylesheet and a repeated header and footer. Classic
scripts (no ES modules: `file://` blocks them) share one global, `window.BOOMSTACK`. The report
rendering moves out of `app.js` into `js/report-view.js`, used by the home page (track only) and the
viewer (track and record). A dependency-free Node script checks the pages.

**Tech Stack:** HTML, CSS, plain JavaScript, anime.js 5.0.1 (vendored), Node 20+ for the check script, Playwright (interactive) for browser checks.

**Spec:** `docs/superpowers/specs/2026-12-09-project-website-design.md`

## Global Constraints

- Every page carries exactly this CSP: `default-src 'none'; script-src 'self' file:; style-src 'self' file: https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' file:; base-uri 'none'; form-action 'none'`.
- No inline `<script>` bodies, no `style=` attributes, no `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write` anywhere in `web/`.
- Package-derived text only through text nodes; only fixed-list values become classes or `data-*`.
- Unknown enum values render as a grey badge with their own word; band `unknown` is purple and never safe; thresholds always called placeholders.
- No dates, roadmap, "planned", "Product vision" wording; nothing about the install gate, audit log, Shadow AI, PyPI/Cargo scanning, dependency-tree scanning or a trained model as features.
- `boomstack install` is described as metadata lookup + `~/.boomstack/events.log` + dry-run, `--execute` runs npm/pip without checking.
- Exit codes on the site: 0 allow, 1 internal error, 2 usage error, 3 warn (scan never confirms a Warn), 4 block.
- Values: t1 = 0.40, t2 = 0.75, medium = 0.20, `s = max(s_rule, s_plugin)`, Python 3.11+, version 0.2.0.
- Colour tokens as in `web/styles.css` today (design doc section 7).
- Commits carry no Claude attribution.

## Review Focus

1. A report file with very long unbroken strings (names, excerpts, URLs): no horizontal page overflow at 390 px. Test: break-ui pass in Task 8.
2. A report missing optional sections (`features: null`, `plugins: []`, `package: null`, empty `findings`): the viewer renders the rest and says what is absent. Test: `check-site.mjs` loads no browser, so this is a Playwright step in Task 3.
3. Opening any page from disk (`file://`) with no network: pages render with system fonts, scripts run. Test: Task 8 Playwright step via a local `file://`-equivalent (fonts blocked).
4. JavaScript disabled: every docs page is fully readable; home and viewer say a script is needed for the examples. Test: Task 8.
5. Keyboard only: every control reachable, visible focus, the section list on the format page usable. Test: Task 8.

---

### Task 1: Site shell and checks

**Files:**
- Create: `web/js/common.js`, `web/tools/check-site.mjs`
- Modify: `web/styles.css`, `web/index.html` (becomes the shell template, content in Task 4)

**Interfaces:**
- Produces: `window.BOOMSTACK = { el(tag, props, ...children), known(value, list) }` in `common.js`; theme toggle (`#theme-toggle`) and copy buttons (`button.copy[data-copy-target="<id>"]` copying the text of the element with that id) wired on every page.
- Produces: header markup with `<nav aria-label="Site">` links `index.html start.html commands.html policy.html report.html format.html` and `aria-current="page"` on the current one; footer with project name, Group 3 APCOER Pune, GitHub repo link, anime.js MIT credit.
- Produces: CSS classes `.doc` (docs page layout: content column ≤ 72ch, optional `.doc-aside`), `.codeblock` (pre + copy button), `.ref-table`, `.callout`.

- [ ] **Step 1: Write `web/tools/check-site.mjs`** (Node, no deps) that exits non-zero when: a page in `PAGES = ["index","start","commands","policy","report","format"]` is missing; a page's CSP differs from the constraint; a relative `href`/`src` points at a missing file (ignore `#` fragments only when the id exists in the target page); a `.js` file under `web/` (except `vendor/`) contains `innerHTML`, `outerHTML`, `insertAdjacentHTML` or `document.write`; any `web/*.html` contains ` style=` or `<script>` with a body; any page text contains `Product vision`, `Planned`, `11 December`, `Shadow AI`.
- [ ] **Step 2:** `node web/tools/check-site.mjs` → FAIL (pages missing).
- [ ] **Step 3:** Build `common.js` (move `el`, `append`, `known`, theme code from `app.js`), the header/footer/doc styles, and stub pages for the five new pages containing only the shell.
- [ ] **Step 4:** `node web/tools/check-site.mjs` → `ok: 6 pages`.
- [ ] **Step 5:** Commit `feat(web): add the site shell shared by every page`.

### Task 2: Report rendering module and real samples

**Files:**
- Create: `web/js/report-view.js`, `web/js/home.js`, `web/js/viewer.js`
- Delete: `web/app.js`
- Modify: `web/reports.js`

**Interfaces:**
- Consumes: `BOOMSTACK.el`, `BOOMSTACK.known`.
- Produces: `BOOMSTACK.report = { validate(report) -> string|null, createTrack(trackEl) -> { show(report, {ride:"now"|"later"}), start(delayMs) }, renderRecord(sheetEl, report), introduceRecord(sheetEl) }`; `BOOMSTACK.samples` is `window.BOOMSTACK_SAMPLES` (`[{ id, title, note, report }]`, ids `blocked`, `typosquat`, `unknown`, `allowed`).
- Produces: `home.js` drives `#samples` + `#track` on `index.html`; `viewer.js` drives `#samples`, `#track`, `#report-file`, `#load-error`, `#provenance`, `#sheet` on `report.html`.

- [ ] **Step 1:** Regenerate the four reports from `main` (`boomstack scan ./fixtures/<fixture>.tgz --json-out …` for the three fixtures built by `tests.fixtures.build_fixtures`, `boomstack scan express@5.2.1 --json-out …`), paste into `reports.js`; the express entry has `install: null` and id `allowed`.
- [ ] **Step 2:** Move the track, motion and record code from `app.js` into `report-view.js` behind the interface above; behaviour unchanged.
- [ ] **Step 3:** Playwright: on `report.html` each sample renders, the crate stops at Policy (blocked/typosquat/unknown) or Install gate is skipped and crate stops at Policy for `allowed` (no install section now); the hostile report test passes (no `img`/`script` injected, `__pwned` false, unknown enums grey).
- [ ] **Step 4:** `node web/tools/check-site.mjs` → ok. Commit `refactor(web): split report rendering out of app.js; regenerate samples from main`.

### Task 3: The viewer shows every v1 field

**Files:**
- Modify: `web/js/report-view.js`, `web/styles.css`, `web/report.html`

**Interfaces:**
- Produces: record parts with ids `rec-summary`, `rec-pipeline`, `rec-risk`, `rec-findings`, `rec-checks`, `rec-package`, `rec-features`, `rec-install`, `rec-limitations`, `rec-raw`; each part's heading links to the matching `format.html#…` section (ids from Task 7).

- [ ] **Step 1:** Add to `web/tools/check-site.mjs` a `fieldsInSample()` that lists every key path in the first sample report (arrays collapsed to `[]`, `features.values.*` collapsed to `features.values`) and writes them to `web/tools/fields.json`; add a Playwright step (below) that checks each path's label appears in the viewer.
- [ ] **Step 2:** Implement the coverage list from the spec ("Viewer coverage"): head facts (`action` when ≠ `effective_action`, `policy_sha256` shortened with full value in `title`, `tool.version`, `duration_ms`, `generated_at`), pipeline table (label, status word, detail, ms), risk (`aggregation`, `components`, `ml.reason`, `reasons`, `family_scores` as small bars, `rules_fired`, `incomplete_reasons`), findings (plus `family`, `plugin_id`, `confidence`, `weight`, `contribution`, every evidence item with `kind`), checks (`plugins` table: id, version, mandatory, status, ms, error), package (all 6.2 fields), features (collapsible; true/non-zero values first, then the rest), install only when not null.
- [ ] **Step 3:** Playwright: each sample shows every field path from `fields.json`; a report with `features: null`, `plugins: []`, `package: null`, `findings: []` renders and says "not in this report" for each.
- [ ] **Step 4:** Commit `feat(web): show every boomstack.report/v1 field in the viewer`.

### Task 4: Home page

**Files:** Modify `web/index.html`, `web/js/home.js`

- [ ] **Step 1:** Content per spec: hero "Check an npm package before you install it." + lede + `boomstack scan express@5.2.1` codeblock; the track with the sample picker (labelled "Example scans") and a link "Open the full report" to `report.html#<id>`; "What it checks" (four plugins with signal examples from code: install hooks `hooks.remote_exec`, `hooks.runs_js`, `hooks.implicit_node_gyp`; code behaviour `code.dynamic_eval`, `exec.child_process`, `obf.*`, `net.ip_literal`; typosquatting `name.edit_distance` against popular names; registry metadata `meta.new_package`, `meta.publisher_change`, skipped for local files); "How it decides" (rules floor + plugins → `s`, bands, five default rules, placeholders); "Under the hood" (Python 3.11+, tree-sitter, in memory, TOML, harmless fixtures, npm only); "Scan, then install".
- [ ] **Step 2:** `report.html` selects the sample named in the URL fragment.
- [ ] **Step 3:** check script ok; Playwright 1280/390 screenshots reviewed. Commit `feat(web): home page`.

### Task 5: Getting started and Commands

**Files:** Modify `web/start.html`, `web/commands.html`

- [ ] **Step 1:** `start.html`: requirements; clone `https://github.com/spongebob2005/BOOM-STACK.git`; venv (bash and PowerShell); `python -m pip install -e .` (and `".[dev]"` + `pytest -q` for contributors); `boomstack --version` → `boomstack, version 0.2.0`; first scans (registry, local tgz); the real text output of the blocked fixture next to its JSON excerpt; `--json-out` → viewer; CI (`--ci` or `CI=true`/`1`, Warn → block via `[modes.ci]`, exit codes).
- [ ] **Step 2:** `commands.html`: `scan` synopsis, target forms, five options with help text from `cli.py`, exit codes 0–4; `install npm|pip` with `--execute` and the honest note; `--version`, `--help`.
- [ ] **Step 3:** Capture the real `boomstack scan` text output (not typed by hand). check script ok. Commit `feat(web): getting started and command reference`.

### Task 6: Policies

**Files:** Modify `web/policy.html`

- [ ] **Step 1:** Rules (in order, first match; `when` keys `band`, `signal`, `complete`, `package`; actions or `{ developer, ci }`); the default policy in full from `src/boomstack/policy/default_policy.toml`; exceptions (required keys `package`, `allow_signals`, `reason`, `expires`; exact version; expired ignored and reported; families never waivable: `acquisition`, `integrity`, `archive`, `analysis`, plus `manifest.identity_mismatch`); `[modes.ci] warn`; strict validation; the six deterministic rules and their placeholder scores; config overrides with `--config` (thresholds, limits).
- [ ] **Step 2:** check script ok. Commit `feat(web): policy guide`.

### Task 7: Report format reference

**Files:** Modify `web/format.html`; create `web/js/format.js`

**Interfaces:** Produces section ids `top-level`, `package`, `stages`, `plugins`, `features`, `findings`, `risk`, `decision`, `install`, `limitations`, `exit-codes`, `reading-safely`, `sample`.

- [ ] **Step 1:** Extend `check-site.mjs`: every path in `fields.json` appears in `format.html` inside a `<code>` → FAIL first.
- [ ] **Step 2:** Write the page from contract 6.1–6.9 with "today" notes (install always null, exit 5 never from scan, only scan writes reports); excerpts from the blocked sample; full sample in `<details>`; link to `docs/report-v1.md` on GitHub. `format.js` marks the current section in the side list (IntersectionObserver); the page works without it.
- [ ] **Step 3:** check script ok. Commit `feat(web): report format reference`.

### Task 8: Quality pass with the frontend skills, README, PR

**Files:** Modify any of the above; `web/README.md`

- [ ] **Step 1:** Run the skills' checks and fix what they find: better-writing (all copy), better-accessibility + Review Focus 4/5, better-typography/better-layout/better-colors/better-ui, mobile-native + fix-layout-shift, break-ui (Review Focus 1–2), better-motion/review of the motion, web-design-guidelines/better-interface final review.
- [ ] **Step 2:** Playwright on all six pages: 1280 and 390, light and dark, reduced motion, JS disabled, fonts blocked; console clean; no overflow.
- [ ] **Step 3:** Update `web/README.md` (pages, scripts, check script, samples regeneration). `node web/tools/check-site.mjs` ok.
- [ ] **Step 4:** Commit `docs(web): describe the site`; report to the owner (push stays with them).
