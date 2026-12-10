import { ACTIONS, type Report, type Verdict } from "./types";

const text = (value: unknown) => (value === null || value === undefined ? "" : String(value));

// A value from a fixed list, or "other": only these ever become class names or data attributes.
export function known<T extends string>(value: unknown, list: readonly T[]): T | "other" {
  return typeof value === "string" && (list as readonly string[]).includes(value) ? (value as T) : "other";
}

export function effectiveVerdict(report: Report): Verdict {
  return known(report.decision?.effective_action, ACTIONS);
}

export function commandLine(report: Report): string {
  const target = report.target ?? {};
  const what = text(target.kind === "local" ? target.path : target.spec);
  if (report.command === "install") {
    return `boomstack install npm ${what}${report.install?.attempted ? " --execute" : ""}`;
  }
  return `boomstack scan ${what}`;
}

export function installFailed(report: Report): boolean {
  const stage = (report.stages ?? []).find((s) => s?.id === "install");
  return report.exit_code === 5 || report.install?.post_check?.status === "failed" || stage?.status === "failed";
}

// The sentences under the verdict: why it is what it is.
export function verdictNotes(report: Report): string[] {
  const decision = report.decision ?? {};
  const verdict = effectiveVerdict(report);
  const action = known(decision.action, ACTIONS);
  const notes: string[] = [];
  if (report.risk?.band === "unknown") notes.push("Risk unknown: the scan did not finish");
  if (verdict === "allow" && installFailed(report)) notes.push("Allowed by the policy, but the install failed.");
  let rule = `Rule ${text(decision.rule_id) || "none"} in policy ${text(decision.policy_version) || "none"}`;
  if (decision.policy_source && decision.policy_source !== "builtin") rule += ` (${text(decision.policy_source)})`;
  notes.push(`${rule}.`);
  if (action === "warn" && verdict === "block") {
    notes.push(
      decision.confirmed_by_user === false
        ? "The policy said Warn and the user declined, so the package was blocked."
        : "The policy said Warn. Nobody confirmed it, so the package counts as blocked.",
    );
  } else if (action === "warn" && verdict === "allow") {
    notes.push("The policy said Warn and the user confirmed it.");
  }
  if (decision.exception_id) notes.push(`Exception applied: ${text(decision.exception_id)}.`);
  return notes;
}
