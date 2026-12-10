# BOOM STACK website rebuild (home and report viewer) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace `web/` with a React + Tailwind + GSAP site whose home page and report viewer use the "checkpoint" theme and real reports from `main` (PR #6 included).

**Architecture:** A Vite multi-page build in `web/` with two entries, `index.html` (home) and `report.html` (viewer). Report logic (types, validation, verdict wording) is plain TypeScript under `src/report/`, tested with Vitest; the checkpoint pieces (conveyor, stamp, tag, slip) are React components shared by both pages, animated with GSAP through `useGSAP`. Samples are real `--json-out` files imported as JSON.

**Tech Stack:** Vite, React 19, TypeScript, Tailwind CSS v4 (`@tailwindcss/vite`), shadcn/ui (Tabs, Button, Table, Accordion), GSAP 3.13+ with ScrollTrigger and `@gsap/react`, `@fontsource-variable/bricolage-grotesque`, `@fontsource/ibm-plex-mono`, Vitest, Playwright, ESLint.

**Spec:** `docs/superpowers/specs/2026-12-10-website-rebuild-design.md` (and, for content rules, `docs/superpowers/specs/2026-12-09-project-website-design.md`).

## Global Constraints

- Everything shown is true of `main` at `2b352a5` or later. No dates, no review/demo/timeline mentions, no roadmap, no invented figures, no "Book a demo"-style buttons; every link goes to a real place.
- Package-derived text is rendered by React as text only. `dangerouslySetInnerHTML` is banned by ESLint (`react/no-danger: "error"`). Only values from fixed lists become class names or data attributes.
- Unknown enum values show as a grey badge with their own word; band `unknown` is never shown as safe; thresholds are labelled "uncalibrated placeholders" wherever shown.
- Built pages carry this CSP meta: `default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'`. `build.assetsInlineLimit: 0` so fonts are never `data:` URLs.
- `base: "./"` so `web/dist/` works from any subpath.
- Theme: dark inspection floor (`--color-bay #0c1a2b`) with light "report paper" sections (`--color-paper #eef1f4`), hazard `#ff5a1f`, tokens as in the preview's `src/index.css`. The light/dark toggle is deferred to the docs-pages phase (the pages already mix floor and paper).
- Type: Bricolage Grotesque Variable (display at `font-stretch` 75–85%), IBM Plex Mono only for real code (commands, signal ids, file:line, excerpts, rule ids).
- Motion only as the spec lists; every GSAP setup sits in `gsap.matchMedia()` with a `(prefers-reduced-motion: no-preference)` branch; reduced motion shows final states.
- No Claude attribution in commits or PR text.

## Review Focus

1. **A report the page has never seen** (opened with "Open a report file", e.g. an `install npm` report with `install.post_check.status: "failed"`, exit 5): the verdict must not read as a plain Allow; the note "Allowed by the policy, but the install failed." appears. Test in Task 2.
2. **Hostile package text** (`<img src=x onerror=...>`, `<script>`, a 400-character name, RTL override characters in an excerpt): shown as text, no element injected, no horizontal overflow at 390px. Test in Task 5.
3. **Scrolling back up through the walkthrough** and switching the walkthrough tab mid-scroll: crate, lamps, readout and stamp stay consistent with the playhead (no lamp lit ahead of the crate). Test in Task 4.
4. **Reduced motion and phones**: no pinning; the station list and stamp show the final state; nothing is hidden at opacity 0. Test in Task 4.
5. **A file that is not a v1 report** (invalid JSON, `boomstack.report/v2`, an array): a clear message from `validateReport`, the previous report stays shown. Test in Task 2 and Task 5.

---

### Task 1: Bring in PR #6 and generate the real reports

**Files:**
- Create: `web/src/samples/allowed-scan.json`, `typosquat.json`, `install-script.json`, `archive-bomb.json`, `path-traversal.json`, `install-dry-run.json`, `install-executed.json`
- Create: `web/tools/make-samples.sh`

**Interfaces:**
- Produces: seven `boomstack.report/v1` JSON files, each unedited CLI output.

- [ ] **Step 1:** Commit the uncommitted home-page work in `web/` as it is (`git commit -m "feat(web): home page sections and report links"`), so the old site is kept in history.
- [ ] **Step 2:** `git merge origin/main` into `feat/website`. Expected: no conflicts (PR #6 touches no file under `web/`).
- [ ] **Step 3:** `python3 -m venv .venv && .venv/bin/python -m pip install -e ".[dev]" && .venv/bin/python -m pytest -q`. Expected: all tests pass; record the count printed.
- [ ] **Step 4:** Write `web/tools/make-samples.sh` (bash, `set -euo pipefail`): build fixtures with `.venv/bin/python -m tests.fixtures.build_fixtures <tmpdir>`; run `boomstack scan` with `--json-out` for `express@5.2.1`, `expresz-1.0.0.tgz`, `bs-fixture-install-remote-1.0.0.tgz`, `bs-fixture-bomb-1.0.0.tgz`, `bs-fixture-traversal-1.0.0.tgz` (non-zero exit codes 3 and 4 are expected, so capture `|| true` per command); then in a fresh temp project (`npm init -y`) run `boomstack install npm express@5.2.1 --json-out install-dry-run.json` and `... --execute --json-out install-executed.json`. Files land in `web/src/samples/`.
- [ ] **Step 5:** Run it. Verify with `jq -r '.decision.effective_action, .risk.band, .exit_code, (.stages[] | select(.id=="audit") | .status)'` on each: allowed-scan allow/low/0/ok; typosquat block/high/3; install-script block/critical/4; archive-bomb block/unknown/3; path-traversal block/critical/4; install-dry-run allow/low/0 with `install.attempted == false`; install-executed allow/low/0 with `install.post_check.status == "passed"`. If the typosquat or bomb numbers differ from these, the files win; note the difference.
- [ ] **Step 6:** Commit `chore(web): regenerate example reports from main (PR #6)`.

### Task 2: Project scaffold and report logic

**Files:**
- Delete: `web/styles.css`, `web/theme.js`, `web/reports.js`, `web/js/`, `web/vendor/`, `web/commands.html`, `web/format.html`, `web/policy.html`, `web/start.html`, `web/tools/check-site.mjs`, `web/tools/viewer-check.js`
- Create: `web/package.json`, `vite.config.ts`, `tsconfig.json`, `eslint.config.js`, `components.json`, `index.html`, `report.html`, `src/styles.css`, `src/lib/utils.ts`, `src/components/ui/*` (shadcn), `src/report/types.ts`, `src/report/validate.ts`, `src/report/verdict.ts`, `src/report/samples.ts`, `src/report/*.test.ts`, `tools/check-dist.mjs`
- Keep: `web/tools/fields.json` (regenerate it from `allowed-scan.json` ∪ `install-executed.json` key paths, same format), `web/favicon.svg` → `web/public/favicon.svg`

**Interfaces:**
- Produces:
  - `type Report` (v1 shape; every field optional-safe), `type Verdict = "allow" | "warn" | "block" | "other"`, `type Band = "low" | "medium" | "high" | "critical" | "unknown" | "other"`, `type StageStatus = "ok" | "warn" | "failed" | "skipped" | "disabled" | "other"`.
  - `known<T extends string>(value: unknown, list: readonly T[]): T | "other"`
  - `validateReport(value: unknown): string | null` with the four messages from today's `validate()` (`web/js/report-view.js:1062`), verbatim.
  - `effectiveVerdict(r: Report): Verdict`
  - `verdictNotes(r: Report): string[]`: today's notes verbatim (`report-view.js:398-428`) plus, when `effective_action === "allow"` and `exit_code === 5` or `install.post_check.status === "failed"` or the `install` stage is `failed`: `"Allowed by the policy, but the install failed."`
  - `samples: { id: string; title: string; note: string; command: string; report: Report }[]` in the order: install-script, typosquat, archive-bomb, path-traversal, allowed-scan, install-dry-run, install-executed. `command` from `commandLine(r)` (today's logic).

- [ ] **Step 1:** Scaffold (`npm create vite` files by hand or the template `react-ts`), add Tailwind v4 via `@tailwindcss/vite`, shadcn init (`npx shadcn@latest init -d`) and add `tabs button table accordion`; GSAP, `@gsap/react`, fonts; Vitest; Playwright (`@playwright/test`). Scripts: `dev`, `build` (`tsc -b && eslint . && vite build && node tools/check-dist.mjs`), `test` (`vitest run`), `e2e` (`playwright test`), `preview`.
- [ ] **Step 2:** `vite.config.ts`: `base: "./"`, multi-page `build.rollupOptions.input` for `index.html` and `report.html`, `assetsInlineLimit: 0`, a small plugin that injects the CSP meta (Global Constraints) in `transformIndexHtml` for `build` only, `@` alias to `src`.
- [ ] **Step 3:** Write failing Vitest tests in `src/report/validate.test.ts` and `verdict.test.ts`: each of the four `validateReport` messages; `effectiveVerdict` for each sample equals its `decision.effective_action`; typosquat notes include `"The policy said Warn. Nobody confirmed it, so the package counts as blocked."`; install-executed with `exit_code` patched to 5 and `install.post_check.status = "failed"` includes `"Allowed by the policy, but the install failed."`; `known("maybe", ["ok"]) === "other"`.
- [ ] **Step 4:** `npm test` → FAIL. Implement `types.ts`, `validate.ts`, `verdict.ts`, `samples.ts`. `npm test` → PASS.
- [ ] **Step 5:** `tools/check-dist.mjs` (Node, no deps): fails if a `dist/*.html` lacks the exact CSP, if any `dist/assets/*.js` contains `dangerouslySetInnerHTML`, or if any built file references `http://` or `https://` other than the GitHub repo URL. `npm run build` → PASS with placeholder pages.
- [ ] **Step 6:** Commit `feat(web): React, Tailwind and GSAP scaffold with tested report logic`.

### Task 3: Checkpoint components

**Files:**
- Create: `src/components/checkpoint/Conveyor.tsx`, `Stamp.tsx`, `Tag.tsx`, `Slip.tsx`, `InkFilter.tsx`, `Mark.tsx`, `src/components/site/Header.tsx`, `Footer.tsx`, `Code.tsx` (command with copy button)
- Port from: the preview at `/tmp/claude-1000/s/655887923210/scratchpad/preview/src/App.tsx` and `index.css` (the reviewed look)

**Interfaces:**
- Consumes: `Report`, `known`, `effectiveVerdict` (Task 2).
- Produces:
  - `<Conveyor report={Report} mode="scroll" | "ride" | "static" />`. `scroll`: a pinned, scrubbed timeline (the preview's) created when `matchMedia(MOTION)` matches, `MOTION = "(min-width: 768px) and (prefers-reduced-motion: no-preference)"`; `ride`: the crate rides once whenever `report` changes; `static`: final state, vertical station list. Below 768px or with reduced motion, `scroll` and `ride` render as `static`. The crate stops at Policy for block/warn-unconfirmed/unknown; for an allow with an `install` stage `ok` it passes the gate and stops at Install gate, and the gate stays open. Lamps lit only for stages up to the stop, from `stages[]` status; skipped/disabled lamps dashed; unknown statuses grey with their word.
  - `<Stamp verdict={Verdict} band={Band} size="sm" | "lg" />` words: Allow, Warn, Block, Unknown (band unknown → "Unknown", violet), other → the raw word, grey.
  - `<Tag>{signalId}</Tag>`, `<Slip report={Report} />` (command, package, hash line from the integrity stage detail, findings count, score and band, rule, stamp).
  - `<Header current="home" | "report" />`: links "How it works" (`index.html#how`), "Install gate" (`index.html#gate`), "Exit codes" (`index.html#exit-codes`), "Report viewer" (`report.html`), GitHub; mobile menu with shadcn-free disclosure button.

- [ ] **Step 1:** Port the components from the preview, replacing its hard-coded sample with props and its inline `style={{ left }}` with a CSS custom property set through `ref.style.setProperty`.
- [ ] **Step 2:** Run `npm run build` → PASS (types, lint, CSP). The components are exercised by the Task 4 and Task 5 end-to-end tests.
- [ ] **Step 3:** Commit `feat(web): checkpoint components (conveyor, stamp, tag, slip)`.

### Task 4: Home page

**Files:**
- Create: `src/pages/home/main.tsx`, `Home.tsx`, `sections/*.tsx`, `e2e/home.spec.ts`
- Modify: `web/index.html`

**Interfaces:**
- Consumes: Task 2 `samples`, Task 3 components.

Sections, in order, copy per the spec's "From the team's status write-up" (no dates, no review): **Hero** (headline "Check an npm package before you install it.", lede, `Code` with `boomstack install npm express@5.2.1 --execute`, buttons "See how it works" → `#how` and "Open the report viewer" → `report.html`, `Slip` for install-script); **The problem** (two sentences); **Walkthrough** `#walk` (shadcn Tabs "A package with a malicious install script" / "express 5.2.1, installed", `Conveyor mode="scroll"`); **How it works** `#how` (the six steps as an ordered list, a real sequence); **How the gate decides** (the 0.40 sentence, the scoring sentence, `s = max(s_rule, s_plugin)`, bands table with default actions, "unknown is never clean", CI turns Warn into Block, placeholder callout); **The install gate** `#gate` (the exact npm command line as `Code`, the five protections with their reasons); **Every outcome** (paper section: table of the seven samples with command, score and band, rule, result, exit code; each row links to `report.html#<id>`); **Exit codes** `#exit-codes` (0–5 with the write-up's meanings); **What it does not do yet** (the spec's list); **Footer** (repo link, report contract link, licences).

- [ ] **Step 1:** Write `e2e/home.spec.ts` (Playwright against `vite preview`): at 1440×900, scrolling to the end of `#walk` shows the Block stamp visible and the readout "Policy"; switching to the express tab and scrolling shows the Install gate lamp lit and no stamp reading Block; scrolling back to the top of `#walk` shows readout "At the entrance" and no lamp lit (Review Focus 3); with `reducedMotion: "reduce"` and at 390×844 the station list is visible, no pin spacer exists and the stamp has opacity 1 (Review Focus 4); no console errors; `document.documentElement.scrollWidth <= innerWidth`; every row link in Every outcome resolves to a sample id.
- [ ] **Step 2:** `npm run e2e -- home` → FAIL.
- [ ] **Step 3:** Build the sections. Copy reviewed with the better-writing rules (plain, active, user's side).
- [ ] **Step 4:** `npm run e2e -- home` → PASS; `npm run build` → PASS.
- [ ] **Step 5:** Screenshots at 1440 and 390 reviewed (frontend-design self-critique, better-layout, better-typography, better-ui); fix what they find.
- [ ] **Step 6:** Commit `feat(web): checkpoint home page`.

### Task 5: Report viewer

**Files:**
- Create: `src/pages/report/main.tsx`, `Viewer.tsx`, `record/*.tsx` (Summary, Pipeline, Risk, Findings, Checks, Package, Features, Install, Limitations, Raw), `e2e/viewer.spec.ts`
- Modify: `web/report.html`

**Interfaces:**
- Consumes: Task 2 (`validateReport`, `verdictNotes`, `samples`), Task 3 (`Conveyor mode="ride"`, `Stamp`, `Tag`).
- Produces: `report.html#<sample id>` selects that sample; a file input labelled "Open a report file" reads a local file with `FileReader` (never uploaded); every rendered field has `data-field="<path>"` using the paths in `tools/fields.json`.

The record covers the site spec's "Viewer coverage" list (`docs/superpowers/specs/2026-12-09-project-website-design.md`), plus `install.detail`, `install.post_check.detail`, `findings[].group` and the audit stage's event id. Raw JSON in a shadcn Accordion, shown with `JSON.stringify(report, null, 2)` as text.

- [ ] **Step 1:** Write `e2e/viewer.spec.ts`: for each sample, every path in `fields.json` that the sample holds has a `[data-field="<path>"]` element; opening a report with `package: null, features: null, plugins: [], findings: []` renders and says "not in this report" for the null parts; a hostile report (name `<img src=x onerror="window.__pwned=1">`, excerpt with `<script>` and `‮`, a 400-character signal id, unknown `band: "severe"`, stage status `"paused"`) injects no `img`/`script`, `window.__pwned` stays undefined, the unknown values show as grey badges with their words, and no horizontal overflow at 390px (Review Focus 2); the exit-5 report from Task 2's test shows "Allowed by the policy, but the install failed." (Review Focus 1); opening invalid JSON, a v2 report and an array each shows the matching `validateReport` message and keeps the previous report (Review Focus 5); `report.html#install-executed` opens with the crate at Install gate.
- [ ] **Step 2:** `npm run e2e -- viewer` → FAIL.
- [ ] **Step 3:** Build the viewer, porting each part's wording from `web/js/report-view.js` (as in git history).
- [ ] **Step 4:** `npm run e2e -- viewer` → PASS; `npm run build` → PASS.
- [ ] **Step 5:** break-ui pass on the record with worst-case data; fix what it finds.
- [ ] **Step 6:** Commit `feat(web): report viewer with every v1 field`.

### Task 6: Quality pass and README

**Files:**
- Modify: `web/README.md`, any component the reviews flag

- [ ] **Step 1:** Run, in order, and fix findings: better-accessibility (keyboard path through tabs, file input, copy buttons; focus visible; headings; skip link; `aria-live` readout), fix-layout-shift (fonts and samples on slow 3G, both pages), animation-performance and gsap-performance (transforms and opacity only, no layout reads in tweens except the cached centres), mobile-native (390px tap targets ≥ 44px, `100svh`), better-colors (measure every text/background pair; record ratios in `web/README.md`), web-design-guidelines and better-interface (final review).
- [ ] **Step 2:** `npm test && npm run build && npm run e2e` → all PASS.
- [ ] **Step 3:** `web/README.md`: how to run (`npm install`, `npm run dev`), build and preview, regenerate samples (`tools/make-samples.sh`), the CSP and text-safety rules, the contrast table, deploy (any static host serving `web/dist/`).
- [ ] **Step 4:** Commit `docs(web): describe the rebuilt site`. Report to the owner; pushing and the PR stay with them.
