import type { Report } from "@/report/types";
import { commandLine } from "@/report/verdict";
import { cn } from "@/lib/utils";
import { Stamp } from "./Stamp";

// The verdict as a torn-off inspection slip, from a real report.
export function Slip({ report, className }: { report: Report; className?: string }) {
  const pkg = report.package ?? null;
  const name = pkg ? String(pkg.name ?? "") : String(report.target?.spec ?? report.target?.path ?? "unknown package");
  const version = pkg ? String(pkg.version ?? "") : "";
  const findings = Array.isArray(report.findings) ? report.findings : [];
  const critical = findings.filter((f) => f?.severity === "critical").length;
  const integrity = (report.stages ?? []).find((s) => s?.id === "integrity")?.detail;
  const score = typeof report.risk?.score === "number" ? report.risk.score : NaN;
  return (
    <aside data-slip aria-label="Example verdict" className={cn("relative", className)}>
      <div className="paper perforated-bottom w-[20rem] max-w-full rotate-[1.5deg] px-6 pb-28 pt-6 shadow-[0_30px_60px_-20px_rgb(0_0_0/0.6)]">
        <p className="untrusted font-mono text-[0.8rem] text-ink-soft">$ {commandLine(report)}</p>
        <p className="untrusted mt-4 text-xl font-bold leading-tight [font-stretch:85%]">
          {name}
          {version && <span className="ml-2 font-mono text-sm font-normal text-ink-soft">{version}</span>}
        </p>
        <dl className="tabular mt-5 grid grid-cols-[auto_minmax(0,1fr)] gap-x-5 gap-y-2 border-t border-paper-line pt-4 text-sm">
          {integrity && (
            <>
              <dt className="text-ink-soft">Hash</dt>
              <dd className="untrusted">{integrity}</dd>
            </>
          )}
          <dt className="text-ink-soft">Findings</dt>
          <dd>
            {findings.length}
            {critical ? `, ${critical} critical` : ""}
          </dd>
          <dt className="text-ink-soft">Score</dt>
          <dd>
            {Number.isFinite(score) ? score.toFixed(2) : "not given"}, <span className="untrusted">{String(report.risk?.band ?? "")}</span>
          </dd>
          {report.decision?.rule_id && (
            <>
              <dt className="text-ink-soft">Rule</dt>
              <dd className="untrusted font-mono text-[0.8rem]">{report.decision.rule_id}</dd>
            </>
          )}
        </dl>
        <span data-slip-stamp className="absolute bottom-6 right-5">
          <Stamp report={report} size="md" />
        </span>
      </div>
    </aside>
  );
}
