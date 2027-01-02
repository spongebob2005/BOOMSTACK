import type { ReactNode } from "react";
import { Tag } from "@/components/checkpoint/Tag";
import { Code } from "@/components/site/Code";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { stampWord } from "@/report/conveyor";
import { samples } from "@/report/samples";
import { GAUGE_BANDS } from "../gauge";

function Section({ id, title, lede, children }: { id: string; title: string; lede?: ReactNode; children: ReactNode }) {
  return (
    <section id={id} aria-labelledby={`${id}-title`} className="mx-auto max-w-304 scroll-mt-6 px-6 py-20 md:px-10 md:py-24">
      <h2 id={`${id}-title`} data-print className="relative w-fit max-w-[22ch] text-[clamp(2rem,1.3rem+2.4vw,3.3rem)] font-bold leading-[0.95] tracking-[-0.02em] text-balance font-stretch-82%">
        <span data-print-words className="block">{title}</span>
        <span className="print-head" aria-hidden="true" />
      </h2>
      {lede && <div className="mt-5 max-w-[62ch] space-y-4 text-lg leading-relaxed text-ink-soft">{lede}</div>}
      <div className="mt-12">{children}</div>
    </section>
  );
}

const STEPS = [
  [
    "Look it up, then download it",
    "It asks OSV whether the exact version is a known malicious package, and blocks it without downloading if so. Otherwise it fetches the archive over HTTPS and checks its hash against the one the registry published.",
  ],
  ["Read it in memory", "The archive is opened in memory, within size limits. The package is never written to disk, and its code never runs."],
  ["Look for risky behaviour", "It extracts features from the install scripts, the JavaScript, the name and the registry history, and four plugins look for risk in them."],
  ["Score it and decide", "The findings become a risk score between 0 and 1, and your policy turns the score into allow, warn or block."],
  ["Install through the gate", "Only after an Allow, or a Warn you confirm, it runs npm with install scripts turned off, then checks that npm installed the same bytes."],
  ["Write it down", "Every run adds one line to an audit log, and the full result can be saved as a JSON report that the report viewer draws."],
] as const;

const PLUGINS = [
  {
    name: "Install scripts",
    text: "What runs when the package is installed, where most malicious packages act: downloads piped to a shell, JavaScript files, encoded payloads, secrets and raw IP addresses. Also dependencies that come from a web address instead of the registry.",
    signals: ["hooks.remote_exec", "hooks.runs_js", "deps.remote_address"],
  },
  {
    name: "Code behaviour",
    text: "What the JavaScript can do, read from its syntax trees: run strings as code, start processes, contact the network, open a remote shell, send data to a capture address, hide what it does. Code an install script runs counts for more.",
    signals: ["code.dynamic_eval", "exec.child_process", "exec.remote_shell", "net.capture_address", "obf.base64_payload"],
  },
  {
    name: "Typosquatting",
    text: "Whether the name is one or two edits away from one of 430 popular npm packages, counting swapped letters and swapped separators. A similar name is a reason to look, not proof.",
    signals: ["name.edit_distance", "name.separator_swap"],
  },
  {
    name: "Registry history",
    text: "How the package was published: a new package, a new publisher, a sudden major-version jump. These are context, so they score low. Skipped for a local .tgz, which has no history.",
    signals: ["meta.new_package", "meta.publisher_change", "meta.version_jump"],
  },
] as const;

export function HowItWorks() {
  return (
    <Section
      id="how"
      title="It looks before npm runs anything."
      lede={
        <>
          <p>
            <code translate="no" className="font-mono text-[0.9em] text-ink">npm install</code> runs a package's install scripts with your own rights,
            before anyone has read its code. A scanner that looks afterwards is too late.
          </p>
          <p>BOOM STACK takes six steps, in this order, and npm only runs at the fifth.</p>
        </>
      }
    >
      <ol data-steps className="grid grid-cols-[minmax(0,1fr)] gap-x-10 gap-y-10 md:grid-cols-2 lg:grid-cols-3">
        {STEPS.map(([title, text], i) => (
          <li key={title}>
            {/* Step 05 is where npm finally runs: its rule is the hazard colour. */}
            <span data-rule className={i === 4 ? "ink-rule is-gate" : "ink-rule"} aria-hidden="true" />
            <p data-step-num className="mt-4 tabular font-mono text-sm text-ink-soft">{String(i + 1).padStart(2, "0")}</p>
            <h3 className="mt-2 text-xl font-bold font-stretch-85%">{title}</h3>
            <p className="mt-2 leading-relaxed text-ink-soft">{text}</p>
          </li>
        ))}
      </ol>

      <h3 className="mt-20 text-2xl font-bold font-stretch-85%">What the four plugins look for</h3>
      <p className="mt-3 max-w-[62ch] leading-relaxed text-ink-soft">
        Before any plugin runs, the download itself is checked: its hash against the registry's record, and the archive for paths that
        escape the package folder, links, special files and sizes past a safety limit.
      </p>
      <div data-scan className="relative mt-8 grid grid-cols-[minmax(0,1fr)] gap-px overflow-hidden rounded-lg border border-paper-line bg-paper-line md:grid-cols-2">
        <span data-scan-beam className="scan-beam" aria-hidden="true" />
        {PLUGINS.map((plugin) => (
          <article key={plugin.name} data-scan-item className="bg-paper p-6">
            <h4 className="text-lg font-bold">{plugin.name}</h4>
            <p className="mt-2 leading-relaxed text-ink-soft">{plugin.text}</p>
            <ul className="mt-4 flex flex-wrap gap-2" aria-label={`Example signals from ${plugin.name.toLowerCase()}`}>
              {plugin.signals.map((signal) => (
                <li key={signal}>
                  <Tag>{signal}</Tag>
                </li>
              ))}
            </ul>
          </article>
        ))}
      </div>
    </Section>
  );
}

const BANDS = [
  ["low", "below 0.20", "allow"],
  ["medium", "0.20 to 0.40", "allow"],
  ["high", "0.40 (t1) to 0.75", "warn"],
  ["critical", "0.75 (t2) and up", "block"],
  ["unknown", "the scan did not finish", "warn; block in CI"],
] as const;

// The score scale, with the default thresholds. On scroll a needle sweeps it and the band it is in
// lights up in the table below. The table carries the same facts, so this is hidden from screen readers.

function ScoreGauge() {
  return (
    <div data-gauge className="mt-10 max-w-3xl" aria-hidden="true">
      <div className="relative">
        <div className="flex h-3 overflow-hidden rounded-full">
          {GAUGE_BANDS.map((b) => (
            <span key={b.band} className={b.fill} style={{ width: `${(b.to - b.from) * 100}%` }} />
          ))}
        </div>
        <span data-needle className="absolute -top-2 -bottom-2 left-0 w-0.5 -translate-x-1/2 rounded-full bg-ink motion-reduce:hidden">
          <span className="absolute -top-1.5 left-1/2 size-2.5 -translate-x-1/2 rotate-45 bg-ink" />
        </span>
      </div>
      <div className="relative mt-3 h-5 font-mono text-xs text-ink-soft">
        {[0, 0.2, 0.4, 0.75, 1].map((t, i, all) => (
          <span
            key={t}
            className={i === 0 ? "absolute left-0" : i === all.length - 1 ? "absolute right-0" : "absolute -translate-x-1/2"}
            style={i === 0 || i === all.length - 1 ? undefined : { left: `${t * 100}%` }}
          >
            {t === 0.4 ? "0.40 t1" : t === 0.75 ? "0.75 t2" : t.toFixed(2)}
          </span>
        ))}
      </div>
      <p data-gauge-readout className="mt-3 font-mono text-sm font-medium motion-reduce:hidden">
        s = <span data-gauge-value className="tabular">0.00</span>: <span data-gauge-band>low band, allow</span>
      </p>
    </div>
  );
}

const FLOORS = [
  ["install_hook_remote_exec", "an install script downloads code and runs it", "1.0"],
  ["integrity_mismatch", "the bytes differ from the registry's integrity record", "1.0"],
  ["archive_path_traversal", "an archive entry escapes the package folder", "1.0"],
  ["install_hook_runs_obfuscated_js", "install-time JavaScript is obfuscated or runs strings as code", "0.8"],
  ["integrity_missing", "no registry integrity record could be checked", "0.6"],
  ["encoded_eval_same_file", "one file carries a base64 payload and runs strings as code", "0.6"],
] as const;

export function Decides() {
  return (
    <Section
      id="decides"
      title="A package passes only when everything checks out."
      lede={
        <>
          <p>
            A package is allowed only when OSV does not list it as malicious, its bytes match the registry, the scan finished, and the
            risk score stays below 0.40.
          </p>
          <p>
            Each finding contributes its severity weight times its confidence. Within a group of related signals only the strongest counts,
            and the groups combine by noisy-OR into the plugin score. Rules for known attack patterns set a floor, and the higher of the
            two is the score.
          </p>
        </>
      }
    >
      <p className="w-fit rounded-md bg-paper-shade px-5 py-3 font-mono text-lg">s = max(s_rule, s_plugin)</p>
      <ScoreGauge />
      <div className="mt-12 grid grid-cols-[minmax(0,1fr)] gap-12 lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
        <div>
          <h3 className="text-xl font-bold font-stretch-85%">Bands and the default policy</h3>
          <Table className="mt-4 tabular">
            <TableHeader>
              <TableRow>
                <TableHead>Band</TableHead>
                <TableHead>Score</TableHead>
                <TableHead>Default action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {BANDS.map(([band, score, action]) => (
                <TableRow key={band} data-band={band}>
                  <TableCell className="font-medium">{band}</TableCell>
                  <TableCell className="whitespace-normal">{score}</TableCell>
                  <TableCell className="whitespace-normal">{action}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          <p className="mt-6 border-l-4 border-warn-ink bg-paper-shade px-4 py-3 leading-relaxed">
            The weights and the thresholds t1 and t2 are placeholders that have not been calibrated on labelled data. A score ranks
            packages; it is not a probability. An unfinished scan is never treated as clean, and in CI, where nobody can answer a Warn,
            the policy turns it into a Block.
          </p>
        </div>
        <div>
          <h3 className="text-xl font-bold font-stretch-85%">Rules that set a floor</h3>
          <div className="mt-4 overflow-x-auto">
            <Table className="tabular">
              <TableHeader>
                <TableRow>
                  <TableHead>Rule</TableHead>
                  <TableHead>Fires when</TableHead>
                  <TableHead className="text-right">Floor</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {FLOORS.map(([rule, when, floor]) => (
                  <TableRow key={rule}>
                    <TableCell className="font-mono text-[0.8rem]">{rule}</TableCell>
                    <TableCell className="whitespace-normal">{when}</TableCell>
                    <TableCell className="text-right">{floor}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </div>
      </div>
    </Section>
  );
}

const PROTECTIONS = [
  [
    "Scripts off twice",
    "--ignore-scripts on the command line and npm_config_ignore_scripts=true in the environment. The variable also reaches the nested npm that prepares git dependencies.",
  ],
  [
    "Strict arguments",
    "Every argument is built from a validated name, exact version and registry URL, then checked against a list of safe characters, because on Windows cmd.exe parses npm.cmd's arguments whatever the quoting.",
  ],
  ["npm from a trusted place", "npm is taken only from absolute PATH folders outside the project, never through a link into the project."],
  ["Pinned settings", "A project .npmrc cannot make npm install globally, do a dry run, or skip writing the lockfile."],
  [
    "Proof after install",
    "npm downloads the package again, so its lockfile entry (or npm-shrinkwrap.json, when present) must carry the scanned version and hash. If it does not, the run fails with exit code 5.",
  ],
] as const;

export function Gate() {
  const executed = samples.find((s) => s.id === "install-executed")!.report;
  const argv = (executed.install?.argv ?? []).slice(1).join(" ");
  const unscanned = Number(executed.install?.unscanned_packages);
  return (
    <Section
      id="gate"
      title="npm runs only after every check passes."
      lede={
        <>
          <p>
            <code translate="no" className="font-mono text-[0.9em] text-ink">boomstack install npm &lt;package&gt; --execute</code> scans the package first.
            It installs only after an Allow, or after a Warn you confirm at the <code translate="no" className="font-mono text-[0.9em] text-ink">Install anyway? [y/N]</code>{" "}
            prompt (<code translate="no" className="font-mono text-[0.9em] text-ink">--yes-warn</code> confirms without asking; in CI the policy decides). Without{" "}
            <code translate="no" className="font-mono text-[0.9em] text-ink">--execute</code> it is a dry run that shows the npm command and runs nothing.
          </p>
          <p>For express 5.2.1 it runs exactly this:</p>
        </>
      }
    >
      <div data-typed>
        <Code command={`npm ${argv}`} className="w-full rounded-lg border-0 bg-ink py-2.5 text-chalk [&_button]:bg-steel [&_button]:text-chalk" />
      </div>
      <ul data-locks className="mt-12 grid grid-cols-[minmax(0,1fr)] gap-x-10 gap-y-8 md:grid-cols-2">
        {PROTECTIONS.map(([title, text]) => (
          <li key={title} className="relative pl-5">
            <span data-lock className="absolute inset-y-0 left-0 w-1 origin-top bg-hazard" aria-hidden="true" />
            <h3 className="text-lg font-bold">{title}</h3>
            <p className="mt-1.5 leading-relaxed text-ink-soft">{text}</p>
          </li>
        ))}
      </ul>
      {Number.isFinite(unscanned) && (
        <p className="mt-10 max-w-[62ch] leading-relaxed text-ink-soft">
          The package's dependencies are installed without being scanned, with their install scripts off too. The report counts them:
          express 5.2.1 brought in <span data-count={unscanned} data-decimals="0" data-count-alone className="tabular">{unscanned}</span>.
        </p>
      )}
    </Section>
  );
}

export function Outcomes() {
  return (
    <Section
      id="outcomes"
      title="Every outcome, from real runs."
      lede={
        <p>
          Each row is a real run of BOOM STACK. The test packages are handmade and harmless: their "malicious" scripts only print text, and
          BOOM STACK never runs them anyway.
        </p>
      }
    >
      <div data-outcomes className="overflow-x-auto">
        <Table className="tabular min-w-4xl">
          <TableHeader>
            <TableRow>
              <TableHead>Run</TableHead>
              <TableHead>Command</TableHead>
              <TableHead>Score, band</TableHead>
              <TableHead>Rule</TableHead>
              <TableHead>Verdict</TableHead>
              <TableHead className="text-right">Exit</TableHead>
              <TableHead>
                <span className="sr-only">Report</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {samples.map((sample) => {
              const { word, tone } = stampWord(sample.report);
              const score = Number(sample.report.risk?.score);
              return (
                <TableRow key={sample.id} data-outcome>
                  <TableCell className="whitespace-normal font-medium">{sample.title}</TableCell>
                  <TableCell className="font-mono text-[0.78rem]">{sample.command.replace("boomstack ", "")}</TableCell>
                  <TableCell>
                    {Number.isFinite(score) ? <span data-count={score} data-decimals="2">{score.toFixed(2)}</span> : "—"},{" "}
                    {String(sample.report.risk?.band ?? "")}
                  </TableCell>
                  <TableCell className="font-mono text-[0.78rem]">{sample.report.decision?.rule_id}</TableCell>
                  <TableCell>
                    <span data-stamp-in className={`stamp text-[0.95rem] tone-${tone}`}>{word}</span>
                  </TableCell>
                  <TableCell className="text-right">{sample.report.exit_code}</TableCell>
                  <TableCell>
                    <a href={`report.html#${sample.id}`} className="inline-block py-1 font-medium underline pointer-coarse:py-3 underline-offset-4 hover:no-underline">
                      Open report<span className="sr-only">: {sample.title}</span>
                    </a>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </div>
    </Section>
  );
}

const EXIT_CODES = [
  ["0", "Allowed (with --execute: installed, and the lockfile check passed)"],
  ["1", "Internal error, or an install whose audit event could not be written"],
  ["2", "Usage error: bad name, version range, missing file or invalid policy"],
  ["3", "Warn that was not confirmed"],
  ["4", "Blocked by the policy"],
  ["5", "npm missing or failed, or the lockfile does not match the scan or could not be checked"],
] as const;

export function ExitCodes() {
  return (
    <Section
      id="exit-codes"
      title="Exit codes a pipeline can act on."
      lede={<p>CI pipelines can act on the exit code alone; people read the terminal report; tools read the JSON.</p>}
    >
      {/* Follows the row being read: what a pipeline sees, and what it does with it. */}
      <p data-exit-term className="mb-6 w-fit rounded-md bg-ink px-4 py-2 font-mono text-sm text-chalk motion-reduce:hidden" aria-hidden="true">
        <span className="text-hazard-ink">$ </span>echo $? <span data-exit-now className="tabular">0</span>
        <span data-exit-says className="ml-3 text-fog">the pipeline carries on</span>
      </p>
      <Table data-exits className="tabular max-w-3xl">
        <TableHeader>
          <TableRow>
            <TableHead className="w-16">Code</TableHead>
            <TableHead>Meaning</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {EXIT_CODES.map(([code, meaning]) => (
            <TableRow key={code} data-exit={code}>
              <TableCell className="font-mono">{code}</TableCell>
              <TableCell className="whitespace-normal">{meaning}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </Section>
  );
}

const AI_LEVELS = [
  ["Trusted", "An approved service, and nothing sensitive in the call", "Forwarded as it is"],
  ["Suspicious", "A service nobody approved, or something sensitive in the call", "Secrets and personal data become placeholders such as [EMAIL_1]"],
  ["Threat", "Several of these together, or a private key", "Files and tools are removed too, and harmful commands and links are cut from the answer"],
  ["Blocked", "No guardrail can help, or a check failed", "Refused, with the reason"],
] as const;

export function AiCalls() {
  return (
    <Section
      id="ai"
      title="It checks calls to AI services too."
      lede={
        <p>
          <code translate="no" className="font-mono text-[0.9em] text-ink">boomstack ai serve</code> runs a gateway on your machine. Point an app at it, and each call is checked before it leaves. The answer gets the real values back, so the app works as before.
        </p>
      }
    >
      <Table className="max-w-248">
        <TableHeader>
          <TableRow>
            <TableHead className="w-32">Level</TableHead>
            <TableHead>When</TableHead>
            <TableHead>What happens</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {AI_LEVELS.map(([level, when, then]) => (
            <TableRow key={level}>
              <TableCell className="font-medium">{level}</TableCell>
              <TableCell className="whitespace-normal">{when}</TableCell>
              <TableCell className="whitespace-normal">{then}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      <p className="mt-10 max-w-[62ch] leading-relaxed text-ink-soft">
        A dashboard shows the calls of several machines together: which app used which AI service, what was found, and what was kept back.
      </p>
      <a href="dashboard-demo.html" className="mt-5 inline-flex min-h-11 items-center rounded-full bg-hazard px-6 font-semibold text-ink hover:bg-hazard-ink">
        Open the dashboard with example data
      </a>
    </Section>
  );
}

const LIMITS = [
  "It misses a lot. In our evaluation on real packages it warned about or blocked 68% of the malicious test packages, and about 2% of the harmless ones.",
  "The known-malicious check finds only versions OSV already lists. A local .tgz is not looked up, because its name is only its own claim.",
  "The weights and the thresholds t1 = 0.40 and t2 = 0.75 were chosen by hand, so a real package can be blocked as a false positive.",
  "There is no machine-learning model: decisions come from rules and plugins only.",
  "For npm, dependencies are not scanned; for pip, every package the install adds is scanned.",
  "The pip install gate accepts wheels only; source distributions are refused.",
  "The AI gateway protects only the apps you point at it. Its patterns miss data without a fixed shape, such as a name in a sentence.",
  "On Windows, the install timeout stops cmd.exe, but a node process npm started may keep running.",
  "Real malware was used only for the evaluation. It was read in a sandbox without network access, and never installed or run.",
] as const;

export function Limits() {
  return (
    <Section id="limits" title="What it does not do yet." lede={<p>Each report also lists the limits that apply to its own run.</p>}>
      <ul className="grid max-w-248 grid-cols-[minmax(0,1fr)] gap-x-10 gap-y-4 md:grid-cols-2">
        {LIMITS.map((limit) => (
          <li key={limit} className="border-t border-paper-line pt-3 leading-relaxed">
            {limit}
          </li>
        ))}
      </ul>
    </Section>
  );
}
