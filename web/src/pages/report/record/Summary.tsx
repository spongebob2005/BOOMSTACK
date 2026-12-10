import { Stamp } from "@/components/checkpoint/Stamp";
import { ACTIONS, type Report } from "@/report/types";
import { commandLine, effectiveVerdict, known, verdictNotes } from "@/report/verdict";
import { Badge, F, Fact, Facts, Sub, obj, orNone, ms, text, Hash } from "./kit";

// 2026-12-10T00:22:49.039Z reads as 2026-12-10 00:22:49 UTC, and wraps at its spaces.
const when = (value: unknown) => {
  const match = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.\d+)?Z$/.exec(text(value));
  return match ? `${match[1]} ${match[2]} UTC` : orNone(value);
};

const VERDICT_WORDS = { allow: "Allow", warn: "Warn", block: "Block" } as const;
export const EXIT_MEANINGS: Record<number, string> = {
  0: "allowed",
  1: "internal error",
  2: "usage error",
  3: "warning not confirmed",
  4: "blocked by policy",
  5: "install failed or did not match the scan",
};

export function subject(report: Report) {
  const pkg = report.package;
  const target = obj(report.target);
  if (pkg && typeof pkg === "object") return `${text(pkg.name)}@${text(pkg.version)}`;
  return text(target.spec || target.path || "unknown package");
}

export function Summary({ report }: { report: Report }) {
  const decision = obj(report.decision);
  const tool = obj(report.tool);
  const action = known(decision.action, ACTIONS);
  const word = (value: unknown, kind: ReturnType<typeof effectiveVerdict>) => (kind === "other" ? orNone(value) : VERDICT_WORDS[kind]);
  const confirmed = decision.confirmed_by_user === true ? "yes" : decision.confirmed_by_user === false ? "no, declined" : "not asked";
  const exit = Number(report.exit_code);
  return (
    <header aria-labelledby="rec-summary-title" className="space-y-8">
      <div className="flex flex-wrap items-start justify-between gap-x-10 gap-y-6">
        <div className="min-w-0 max-w-[48rem]">
          <h2 id="rec-summary-title" className="untrusted text-[clamp(1.8rem,1.2rem+2vw,2.8rem)] font-bold leading-[1.02] tracking-[-0.015em] [font-stretch:82%]">
            {subject(report)}
          </h2>
          <p className="mt-3">
            <F path="command" as="code" className="untrusted font-mono text-sm text-ink-soft">
              $ {commandLine(report)}
            </F>
          </p>
          <div className="mt-5 space-y-1.5">
            {verdictNotes(report).map((note) => (
              <p key={note} className="untrusted max-w-[62ch]">
                {note}
              </p>
            ))}
          </div>
        </div>
        <F path="decision.effective_action" className="shrink-0">
          <Stamp report={report} size="lg" />
        </F>
      </div>

      <div className="grid grid-cols-[minmax(0,1fr)] gap-x-12 gap-y-8 md:grid-cols-2">
        <div>
          <Sub>Run</Sub>
          <Facts className="mt-2">
            <Fact path="mode" term="Mode">{orNone(report.mode)}</Fact>
            <Fact path="exit_code" term="Exit code">
              {orNone(report.exit_code)}, {EXIT_MEANINGS[exit] ?? "unknown code"}
            </Fact>
            <Fact path="generated_at" term="Generated">
              <time dateTime={text(report.generated_at)}>{when(report.generated_at)}</time>
            </Fact>
            <Fact path="duration_ms" term="Took">{ms(report.duration_ms)}</Fact>
            <Fact path="tool" term="Tool">
              <F path="tool.name">{orNone(tool.name)}</F> <F path="tool.version">{orNone(tool.version)}</F>
            </Fact>
            <Fact path="schema" term="Format">
              <code translate="no" className="font-mono text-[0.9em]">{orNone(report.schema)}</code>
            </Fact>
          </Facts>
        </div>
        <F path="decision" as="div">
          <Sub>Decision</Sub>
          <Facts className="mt-2">
            <Fact path="decision.action" term="Policy said">
              <Badge tone={action === "other" ? "other" : action}>{word(decision.action, action)}</Badge>
            </Fact>
            <Fact path="decision.confirmed_by_user" term="Confirmed">{confirmed}</Fact>
            <Fact path="decision.rule_id" term="Rule">
              <code translate="no" className="font-mono text-[0.9em]">{orNone(decision.rule_id)}</code>
            </Fact>
            <Fact path="decision.policy_version" term="Policy">{orNone(decision.policy_version)}</Fact>
            <Fact path="decision.policy_source" term="Policy from">{orNone(decision.policy_source)}</Fact>
            <Fact path="decision.policy_sha256" term="Policy hash">
              <Hash>{orNone(decision.policy_sha256)}</Hash>
            </Fact>
            <Fact path="decision.exception_id" term="Exception">{orNone(decision.exception_id)}</Fact>
          </Facts>
        </F>
      </div>
    </header>
  );
}
