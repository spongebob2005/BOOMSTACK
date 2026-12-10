# BOOM STACK website rebuild: design

Date: 2026-12-10. Branch: `feat/website`. Folder: `web/`.
Supersedes the stack and visual sections of `2026-12-09-project-website-design.md` (the "site
spec"). Its pages, content rules and anti-goals still hold unless this document says otherwise.

## Intent

The owner finds the current UI off and wants it rebuilt with a theme that fits the project idea
(not taken from other products' sites), on React, Tailwind and GSAP, using every installed
frontend skill that applies to that stack.

## The theme: "The checkpoint"

BOOM STACK is a checkpoint: a package arrives, stations inspect it without opening it to run it,
and a gate stamps a verdict before it may be installed. The whole site is drawn from that idea.

- **Packages are crates** on a conveyor; the scan's real stages are the stations; the policy is the
  gate. (The logo, stacked layers under a burst, already reads as a crate under inspection.)
- **Verdicts are stamps.** Allow, Warn and Block land as rubber-stamp marks in their colour; an
  unfinished scan gets a violet "Unknown" stamp, never a safe one.
- **Signals are shipping tags:** small mono labels (`hooks.remote_exec`) with a punched-hole tag
  shape, used wherever a signal id appears.
- **Blueprint surface:** dark navy panels with a faint measuring grid, as on an inspection
  console; hazard orange marks only what needs attention (the gate, the primary action, Block's
  stripe). The light theme is the printed inspection report: paper white, navy ink, the same tags
  and stamps.
- **Palette:** navy `#0b1220`, hazard orange `#ff5a1f`, and the existing verdict colours, which
  already meet WCAG AA in both themes. better-colors re-checks every pair.
- **Type:** Bricolage Grotesque for display and UI, IBM Plex Mono for commands, tags and data,
  self-hosted with `@fontsource` (no request to Google any more).

## Stack (the owner's choice)

- **Vite + React 19 + TypeScript.** Builder's call: TypeScript types the `boomstack.report/v1`
  shape, which the viewer reads from untrusted files.
- **Vite multi-page build:** one HTML entry per page (`index`, `start`, `commands`, `policy`,
  `report`, `format`), so every page keeps a real URL, works on any static host and needs no
  client router.
- **Tailwind CSS v4** (`@tailwindcss/vite`), design tokens in `@theme`, dark/light with a class on
  `<html>`, set before paint.
- **shadcn/ui** for accessible primitives: Button, Tabs, Card, Table, Accordion, Tooltip, Sheet
  (phone menu), Badge. Restyled to the theme.
- **GSAP 3.13+** with `@gsap/react` (`useGSAP`) and ScrollTrigger; all plugins are free on npm.
  Replaces anime.js. `gsap.matchMedia()` handles reduced motion and screen sizes.
- **Vitest** for report parsing and validation; **Playwright** for pages.

### What this costs (owner to know)

- The site no longer opens by double-clicking a file: it runs with `npm run dev`, or
  `npm run build` then `npm run preview`, or from any static host. Node is needed to build.
- `web/` gains `package.json` and `node_modules/` (ignored by git); the build goes to `web/dist/`.
- The old static files (`styles.css`, `js/`, `reports.js`, `vendor/anime*`, `theme.js`) are
  replaced. Their content, samples and security rules move into the new code.

## Aligned with PR #6 (merged 2026-12-09, after this branch started)

PR #6 ("audit log, npm install gate and a clearer terminal report") changed what is true, so
the site follows `main` as of commit `2b352a5`:

- **The branch takes `main` first:** `origin/main` is merged into `feat/website` before any
  rebuild work, so the samples and facts come from the current code.
- **The install gate is built and described.** `boomstack install npm <spec> --execute` scans
  first and installs only after an Allow or a confirmed Warn (`Install anyway? [y/N]`,
  `--yes-warn`, the policy decides in CI). It runs exactly `npm install <name>@<version>
  --ignore-scripts --save-exact --no-audit --no-fund --registry=<scanned registry>` and then
  checks that `package-lock.json` (or `npm-shrinkwrap.json`) records the scanned version and
  integrity; a mismatch is an integrity alarm, exit 5. Without `--execute` it is a dry run that
  shows the npm command. Dependencies are installed without being scanned; the report counts
  them. The site spec's anti-goal "implying `boomstack install` checks a package" is reversed:
  `install npm` now does check it.
- **The audit log is built and described.** Every `scan` and `install npm` appends one
  `boomstack.audit/v2` line to `~/.boomstack/events.log`, including failed and interrupted runs;
  it records identity, hashes, plugin statuses, signals and locations, score, decision, install
  outcome and exit code, and never excerpts, explanations, error messages or environment
  variables. The report's Audit log stage names the event id.
- **pip is metadata only:** `install pip` shows PyPI metadata and installs nothing (no
  `--execute`).
- **Terminal output:** coloured verdicts, severities and stages (off with `--no-color`,
  `NO_COLOR`, `--json` or a non-terminal), an integrity line, a score line with `s_rule`,
  `s_plugin` and `s_ml`, the pipeline line, and `plugin list` for the four built-in plugins.
- **Exit codes 0 to 5**, with 5 now used (integrity alarm after install) and 1 also covering an
  install whose audit event could not be written.
- **Report format:** `scan` and `install npm` both write reports; the `install` section is
  filled for install runs (dry run: `attempted: false` with the `argv`); additive fields
  `install.detail`, `install.post_check.detail` and `findings[].group`; `audit` is `ok` with the
  event id; `install` is `ok`, `failed` or `skipped` as `docs/report-v1.md` now describes.
- **Samples regenerated from `main`.** The three fixture scans are rerun (their Audit log stage is
  now `ok`). The allowed sample becomes a real `boomstack install npm express@5.2.1 --execute
  --json-out ...` run in a throwaway project folder, so the site shows a package passing the gate
  with a real `install` section. This run needs the network and npm, and adds lines to the
  owner's `~/.boomstack/events.log`, as any use of the tool does.
- **The checkpoint uses both outcomes.** The walkthrough's blocked crate is stopped at the gate;
  the hero or the example scans also show the express crate passing the gate into Install gate
  and Audit log, both lit.
- **Home's "Scan, then install" becomes "Install through the gate"**: one command,
  `boomstack install npm <spec> --execute`, with `boomstack scan` kept for checking without
  installing (and in CI).

Still not built, so never described as working: Shadow AI, PyPI or Cargo scanning, scanning
dependencies, the ML model, gated pip installs. They appear only in "What it does not do yet"
(below), in the words every report already uses.

### From the team's status write-up of 10 Dec 2026

The owner supplied the team's write-up "BOOM STACK: what is built (11 Dec 2026) and what comes
next" as the source for aligning the site with PR #6. What it adds to this design:

- **How it will be used.** It is shown to an external reviewer: the demo opens the home page and
  its pipeline, and later opens the real install report with "Open a report file". Both must work
  with every real report, on a projector, without network access beyond the page itself. The
  site itself never mentions the review, the demo, dates or the team's timeline: it describes
  the project idea and what the tool does (owner's instruction).
- **Home follows the write-up's story:** the problem (npm runs install scripts with the
  developer's rights before anyone reads the code; a scanner after the install is too late); the
  six steps in order (download and hash check, read in memory, features and four plugins, score
  and policy, install with scripts off and the lockfile proof, audit line and JSON report); how the
  gate decides ("allowed only when its bytes match the registry, the scan finished and the score
  stays below 0.40"; each finding contributes severity weight times confidence, only the strongest
  per group counts, groups combine by noisy-OR into `s_plugin`, `s = max(s_rule, s_plugin)`; bands;
  unknown never clean; CI turns Warn into Block); and the install gate's five protections with the
  reason for each (scripts off twice, strict arguments, npm from a trusted place, pinned settings,
  proof after install).
- **"Every outcome" table:** one row per real run with command, score and band, deciding rule,
  result and exit code, each row opening its report in the viewer. The runs that can be reproduced
  here from `main` are generated fresh and become the samples: `scan express@5.2.1` (Allow),
  `scan` of the `expresz` fixture (Warn, unconfirmed), the install-script fixture (Block), the
  archive bomb (unknown), the path-traversal fixture (Block), `install npm express@5.2.1` (dry
  run) and `install npm express@5.2.1 --execute` (installed, lockfile matched). The write-up's
  two other runs used a test registry and a test fake; they are not real-world runs, so they are
  not shown as samples, but the exit-5 case is used in the viewer's tests.
- **The write-up's two landing-page gaps are fixed:** the express sample's made-up install section
  is replaced by the real `--execute` report, and an install that failed after the policy allowed
  it (exit 5) shows the note "Allowed by the policy, but the install failed." under the verdict.
- **Exit codes 0 to 5** with the write-up's meanings, including 5 for npm missing or failed or a
  lockfile that does not match or could not be checked.
- **"What it does not do yet"** (a short, plain section, present tense, no dates or phases): no
  accuracy figures until an evaluation exists; weights and thresholds are hand-picked placeholders
  and a real package can be blocked as a false positive; no machine-learning model; dependencies
  installed unscanned and counted; only npm installs are gated (`install pip` shows metadata);
  Shadow AI audit is not built; on Windows the install timeout stops `cmd.exe` but a `node` it
  started may keep running; the test packages are handmade and harmless.
- **Figures only when checked here.** The test count is shown only if `pytest` on the merged
  branch confirms it; the Windows timings are left out (they were measured on another machine).
  The paper mapping, the demo script, expected questions and the timeline stay in the write-up,
  not on the site.

## Order of work (owner's choice)

1. **Now:** merge `main` (PR #6), regenerate the real reports, and rebuild the **home page** and
   the **report viewer** in React. Until the docs pages exist, the header links to sections of the
   home page ("How it works", "Install gate", "Exit codes"), the report viewer and GitHub, never to
   an empty page.
2. **After:** Get started, Commands, Policies and Report format in the same stack and theme.

## Rules carried over

- Everything shown is true of the code on `main`; no roadmap, dates, demo buttons or invented
  figures. The four sample reports are real `boomstack scan` output (now `src/samples/*.json`).
- Package text is untrusted: rendered by React as text only. `dangerouslySetInnerHTML` is
  banned (an ESLint rule fails the build). Only values from fixed lists become class names.
- Report compatibility: unknown fields ignored, unknown enum values shown as a grey badge with
  their own word, band `unknown` never shown as safe, thresholds labelled as placeholders.
- A Content-Security-Policy on every built page: scripts, styles and fonts from `'self'` only.
- WCAG 2.2 AA, keyboard use, a skip link, visible focus, reduced motion respected.

## Pages

### Home

1. **Hero.** Headline "Check an npm package before you install it.", the lede, a copyable
   `boomstack scan express@5.2.1`, and two buttons: "Get started" and "Open the report viewer".
   Beside it, the checkpoint: a crate on the conveyor at the gate, with the verdict stamp from a
   real sample report.
2. **Follow one package (the signature moment).** A pinned section driven by scroll (GSAP
   ScrollTrigger, scrubbed): the blocked fixture's crate moves through the twelve real stages; at
   each one a side panel shows that stage's real status and detail from its report; at Policy the
   gate closes and the Block stamp lands. On phones and with reduced motion it becomes a static
   vertical list of the same stages, with no pinning.
3. **Example scans.** Tabs for the four samples (blocked, typosquat, unfinished, allowed). Each
   tab shows the stamp, the score on a gauge with the bands, the top findings as tags with
   their file and line, and "Open the full report".
4. **What it checks.** A card for the download checks (hash against the registry's integrity
   record; archive paths, links, special files and size limits), then the four plugins: install
   scripts, code behaviour, typosquatting, registry history, each with its signal tags.
5. **How it decides.** `s = max(s_rule, s_plugin)`, the band scale with default actions, the rules
   that set a floor, and the placeholder note.
6. **Scan, then install.** Three steps with their commands and the exit codes.
7. **Under the hood.** Python 3.11+, tree-sitter, read in memory, TOML, harmless test packages,
   npm only.
8. **Footer** as today.

Copy comes from the current home page in the working tree (written to the site plan's Task 4)
and is reviewed with better-writing.

### Get started, Commands, Policies, Report format

A docs layout: page title band, a sticky section list on wide screens (current section marked;
a Sheet on phones), content at about 68 characters per line, commands in terminal panels with
copy buttons, reference tables, callouts. Content exactly as the site spec and its plan (Tasks 5
to 7) define it, with the real `boomstack scan` text output captured from the CLI.

### Report viewer

The sample tabs plus "Open a report file" (read in the browser, never uploaded), the conveyor
for that report, and the inspection record covering every v1 field (the site spec's "Viewer
coverage" list, which `web/tools/fields.json` checks). Behaviour matches today's viewer.

## Motion (GSAP)

Only these move:

1. Hero load: one short timeline (headline, lede, actions, then the crate rolls to the gate).
2. The scroll walkthrough (above), scrubbed to scroll, pinned on wide screens only.
3. The crate ride when a sample is picked, the stamp landing at the gate, and the score needle's
   sweep in the record and the tabs.
4. Sections fade and rise once when they first enter view (short, 16px, once only).
5. Copy button: icon swap to a check.

With reduced motion, every one of these shows its final state (with at most a short fade), and
nothing is pinned. motion-design, better-motion and the GSAP skills set timing and easing; the
gsap-performance rules apply (transforms and opacity only).

## Skills used

Applied while building: frontend-design and design-taste-frontend (the theme pass), shadcn and
tailwind-v4-shadcn (setup, components), tailwind-design-system (tokens), gsap-core,
gsap-timeline, gsap-scrolltrigger, gsap-react, gsap-performance, gsap-utils, motion-design,
animate, choreograph, better-motion, better-colors, better-typography, better-layout,
better-ui, better-writing, better-accessibility, mobile-native, vercel-react-best-practices.
Applied while reviewing: break-ui (viewer with worst-case reports), fix-layout-shift,
animation-performance, review via better-interface, web-design-guidelines and emil-design-eng.
Not used, because they do not fit a static docs-and-product site: Three.js, TanStack Query (no
server data), React Native/Expo, gestures, Remotion, Sonner, stageshow (the site shows real
data, not mocked product UI).

## Testing

- Vitest: report validation, verdict and band logic, unknown enums, the hostile report (HTML and
  script in package text render as text).
- Playwright on all six pages at 1440 and 390 wide, dark and light, reduced motion: no console
  errors, no horizontal overflow, the walkthrough reaches Block, every field in `fields.json`
  appears in the viewer and on the format page, every internal link resolves.
- `npm run build` passes with the ESLint rule and type check; the built pages carry the CSP.

## Calls made while writing this (owner to check)

- TypeScript rather than plain JavaScript.
- A multi-page build rather than a single-page app with a router.
- Fonts self-hosted instead of loaded from Google.
- Dark is the default theme when no choice is saved; the toggle remembers a choice.
- The current uncommitted home-page copy is reused as the starting text.

## Left to the builder

Exact spacing, grid sizes, gradient and grid-line values, stamp artwork (CSS/SVG), tag shape,
GSAP durations and eases within the motion rules, and the order of cards inside a section.
