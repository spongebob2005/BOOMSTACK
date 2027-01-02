// Made-up activity for the dashboard on the website. Apps, machines and calls are invented; the
// scores and signs of packages are from real scans. Everything is counted as dashboard/src/store.ts
// counts it, so the page shows what the real one would show for the same events.
import type { AiEvent, Count, PackageEvent, Scope, Source, Summary, UsageBy } from "../dashboard/api";
import { dayOf } from "../dashboard/columns";

const DAY = 86_400_000;
const PAGE = 25;
const TOP = 10;
const MACHINES = ["laptop-asha", "laptop-ravi", "laptop-meera", "build-server"];
// Before this many days ago the policy only logged, as it does when a team introduces it in stages.
const ENFORCED = 45;

type Call = AiEvent & { bytes: number };
type Log = Summary["logs"][number];
export interface Activity {
  ai: Call[]; // newest first, like the others
  packages: PackageEvent[];
  logs: Log[];
}

/** The same numbers on every visit. */
function dice(seed: number) {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
}

const email = (count: number): Count => ({ name: "personal.email", count });
const one = (name: string): Count => ({ name, count: 1 });

// How often (of 100), app, service, what the policy does, what was found
const CALLS: [number, string | null, string, AiEvent["outcome"], Count[]][] = [
  [30, "support-bot", "openai", "clean", []],
  [24, "code-helper", "anthropic", "clean", []],
  [12, "support-bot", "openai", "guarded", [email(1)]],
  [7, "invoice-reader", "openai", "guarded", [email(2), one("personal.phone")]],
  [4, "invoice-reader", "openai", "guarded", [one("personal.iban")]],
  [6, "code-helper", "anthropic", "guarded", [one("secret.api_key")]],
  [3, "code-helper", "anthropic", "rerouted", [one("secret.private_key")]],
  [5, "invoice-reader", "openai", "rerouted", [one("personal.card"), email(1)]],
  [4, "notes-script", "mistral", "guarded", [one("service.unapproved")]],
  [3, null, "mistral", "guarded", [one("service.unapproved"), one("personal.phone")]],
  [2, null, "deepseek", "blocked", [one("service.blocked")]],
];

// How often (of 100), name, version, package manager, score, decision, signs
const CHECKS: [number, string, string, string, number, PackageEvent["outcome"], string[]][] = [
  [16, "react", "19.3.1", "npm", 0, "allow", ["env.read"]],
  [14, "express", "5.3.0", "npm", 0.1, "allow", ["code.dynamic_name", "env.read", "fs.access", "net.outbound"]],
  [12, "zod", "4.6.7", "npm", 0.1, "allow", ["code.dynamic_eval", "code.parse_errors", "meta.single_maintainer"]],
  [10, "lodash", "4.18.1", "npm", 0.1, "allow", ["code.dynamic_eval", "meta.single_maintainer"]],
  [14, "requests", "2.34.2", "pip", 0.1, "allow", ["code.dynamic_name", "env.read", "fs.access", "net.outbound", "secrets.credentials"]],
  [10, "flask", "3.1.3", "pip", 0.19, "allow", ["code.dynamic_eval", "code.dynamic_name", "env.read", "fs.access", "net.outbound"]],
  [8, "esbuild", "0.28.2", "npm", 0.6031, "warn", ["exec.child_process", "hooks.present", "hooks.runs_js", "net.outbound"]],
  [5, "expresz", "1.0.0", "npm", 0.495, "warn", ["name.edit_distance"]],
  [4, "nx", "24.2.1", "npm", 0.872425, "block", ["code.dynamic_eval", "exec.child_process", "hooks.present", "hooks.runs_js", "secrets.spread"]],
  [5, "bs-fixture-install-remote", "1.0.0", "npm", 1, "block", ["hooks.ip_literal", "hooks.network_fetch", "hooks.remote_exec", "obf.base64_payload"]],
  [2, "", "", "npm", 0, "failed", []],
];

function pick<T extends [number, ...unknown[]]>(rows: T[], roll: number): T {
  let left = roll * rows.reduce((sum, row) => sum + row[0], 0);
  return rows.find((row) => (left -= row[0]) < 0) ?? rows[0];
}

/** A year of it up to now: more on weekdays than at weekends, and more as the team got used to it. */
export function activity(now: number): Activity {
  const roll = dice(20270102);
  const between = (low: number, high: number) => Math.round(low + roll() * (high - low));
  const ai: Call[] = [];
  const packages: PackageEvent[] = [];
  const logs: Log[] = [];
  for (let ago = 364; ago >= 0; ago--) {
    const midnight = new Date(now - ago * DAY);
    midnight.setHours(0, 0, 0, 0);
    const weekend = midnight.getDay() % 6 === 0;
    const grown = 0.3 + 0.7 * (1 - ago / 364);
    // Always thrown, also for hours that are still to come, so that a day keeps its events.
    const time = () => new Date(midnight.getTime() + (8 + roll() * 11) * 3_600_000);
    const machine = () => MACHINES[Math.floor(roll() * MACHINES.length)];

    for (let n = Math.round((weekend ? 3 : between(16, 30)) * grown); n > 0; n--) {
      const [, app, service, wanted, findings] = pick(CALLS, roll());
      const outcome = ago >= ENFORCED && wanted !== "clean" ? "unguarded" : wanted;
      const at = time().toISOString();
      const tokens = { input: between(90, 1900), output: between(40, 800) };
      ai.push({
        id: `call-${ago}-${n}`, machine: machine(), at, outcome, service, app, findings,
        reason: outcome === "blocked" ? "the policy blocks this service" : null,
        sentTo: outcome === "blocked" ? null : outcome === "rerouted" ? "ollama" : service,
        bytes: tokens.input * 4,
        ...(outcome !== "blocked" && { answer: { tokens } }),
      });
    }
    for (let n = Math.round((weekend ? 1 : between(3, 8)) * grown); n > 0; n--) {
      const [, name, version, manager, score, outcome, signals] = pick(CHECKS, roll());
      const command = roll() < 0.6 ? "install" : "scan";
      const failed = outcome === "failed";
      packages.push({
        id: `check-${ago}-${n}`, machine: machine(), at: time().toISOString(), outcome, command, manager, signals,
        name: failed ? null : name, version: failed ? null : version, score: failed ? null : score,
        dependencies: null, stoppedBy: [], installed: command === "install" && outcome === "allow",
        error: failed ? "NotFound" : null,
      });
    }
    if (ago % 14 === 3) {
      const at = new Date(midnight.getTime() + 9 * 3_600_000).toISOString();
      logs.push({ machine: "build-server", at, totals: [{ name: "lines", count: 20_000 }, { name: "blocked", count: between(0, 3) }, { name: "not approved", count: between(5, 40) }, { name: "approved", count: between(200, 600) }] });
    }
  }
  const tidy = <T extends { at: string }>(list: T[]) => list.filter((e) => Date.parse(e.at) <= now).sort((a, b) => b.at.localeCompare(a.at));
  return { ai: tidy(ai), packages: tidy(packages), logs: tidy(logs) };
}

function tally(names: string[]): Count[] {
  const counts = new Map<string, number>();
  for (const name of names) counts.set(name, (counts.get(name) ?? 0) + 1);
  return [...counts].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
}

function byDay(list: { at: string; outcome: string }[]) {
  const counts = tally(list.map((e) => `${dayOf(new Date(e.at))} ${e.outcome}`));
  return counts.map(({ name, count }) => ({ day: name.slice(0, 10), outcome: name.slice(11), count }));
}

function usage(calls: Call[]) {
  const sum = (of: (call: Call) => number | undefined) => calls.reduce((total, call) => total + (of(call) ?? 0), 0);
  return { calls: calls.length, inputTokens: sum((c) => c.answer?.tokens?.input), outputTokens: sum((c) => c.answer?.tokens?.output), bytes: sum((c) => c.bytes) };
}

function usageBy(calls: Call[], field: "app" | "service"): UsageBy[] {
  return [...new Set(calls.map((c) => c[field]))]
    .map((name) => {
      const own = calls.filter((c) => c[field] === name);
      const of = (outcome: string) => own.filter((c) => c.outcome === outcome).length;
      return { name, ...usage(own), guarded: of("guarded"), rerouted: of("rerouted"), blocked: of("blocked"), unguarded: of("unguarded") };
    })
    .sort((a, b) => b.calls - a.calls)
    .slice(0, TOP);
}

export function summarize(all: Activity, { days, machine }: Scope, now: number): Summary {
  const shown = <T extends { at: string; machine: string }>(list: T[]) => within(list, days, machine, now);
  const [ai, packages] = [shown(all.ai), shown(all.packages)];
  return {
    ai: {
      outcomes: tally(ai.map((c) => c.outcome)),
      byDay: byDay(ai),
      usage: usage(ai),
      apps: usageBy(ai, "app"),
      services: usageBy(ai, "service"),
      findings: tally(ai.flatMap((c) => c.findings.map((f) => f.name))).slice(0, TOP),
    },
    packages: { outcomes: tally(packages.map((c) => c.outcome)), byDay: byDay(packages), signals: tally(packages.flatMap((c) => c.signals)).slice(0, TOP) },
    logs: shown(all.logs).slice(0, 5),
    machines: [...MACHINES].sort().map((name) => {
      const times = [all.ai, all.packages, all.logs].flatMap((list) => list.find((e) => e.machine === name)?.at ?? []);
      return { name, lastSeen: times.sort().at(-1) ?? null };
    }),
  };
}

const within = <T extends { at: string; machine: string }>(list: T[], days: number, machine: string, now: number) =>
  list.filter((e) => Date.parse(e.at) >= now - days * DAY && (!machine || e.machine === machine));

/** Answers like the server, from the memory of the page. */
export function example(now = Date.now()): Source {
  const all = activity(now);
  return {
    summary: async (scope) => summarize(all, scope, now),
    events: async <T,>(lane: "ai" | "packages", { days, machine }: Scope, outcome: string, before: string | null) => {
      const found = within<AiEvent | PackageEvent>(all[lane], days, machine, now).filter((e) => !outcome || e.outcome === outcome);
      const start = before ? found.findIndex((e) => e.id === before) + 1 : 0;
      const events = found.slice(start, start + PAGE);
      return { events: events as T[], next: found.length > start + PAGE ? events[PAGE - 1].id : null };
    },
  };
}
