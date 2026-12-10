import { Tag } from "@/components/checkpoint/Tag";
import { SEVERITIES, type Report } from "@/report/types";
import { known } from "@/report/verdict";
import { Badge, F, StackedFact as Fact, Note, Part, fixed, list, obj, orNone, severityTone, text, yesNo } from "./kit";

export function Findings({ report }: { report: Report }) {
  if (!Array.isArray(report.findings)) {
    return (
      <Part id="rec-findings" path="findings" title="Findings">
        <Note>The findings list is not in this report.</Note>
      </Part>
    );
  }
  const findings = report.findings.map(obj);
  if (!findings.length) {
    return (
      <Part id="rec-findings" path="findings" title="No findings">
        <Note>None of the checks fired. That is not proof the package is safe: see what was not checked below.</Note>
      </Part>
    );
  }
  const counted = findings.filter((f) => f.counted).length;
  return (
    <Part id="rec-findings" path="findings" title={`Findings: ${findings.length}, ${counted} counted in the score`}>
      <Note>Strongest first. Only the strongest finding of each group counts; the rest are shown so you can see all the evidence.</Note>
      <ol className="space-y-4">
        {findings.map((finding, i) => {
          const severity = known(finding.severity, SEVERITIES);
          const evidence = list(finding.evidence).map(obj);
          return (
            <F
              key={i}
              as="li"
              path="findings[]"
              className={`grid grid-cols-[minmax(0,1fr)] gap-x-6 gap-y-3 rounded-lg border border-paper-line p-5 md:grid-cols-[6.5rem_minmax(0,1fr)] ${finding.counted ? "bg-paper" : "bg-paper-shade/60"}`}
            >
              <div>
                <Badge path="findings[].severity" tone={severityTone(finding.severity)}>
                  {severity === "other" ? orNone(finding.severity) : severity}
                </Badge>
              </div>
              <div className="min-w-0 space-y-3">
                <p className="flex flex-wrap items-center gap-2">
                  <F path="findings[].signal_id" className="inline-block max-w-full">
                    <Tag>{orNone(finding.signal_id)}</Tag>
                  </F>
                  {finding.in_script === true && <span className="rounded-full bg-hazard px-2 text-[0.8rem] font-semibold text-ink">runs at install</span>}
                  {finding.suppressed_by ? (
                    <span className="untrusted text-[0.85rem] text-ink-soft">waived by {text(finding.suppressed_by)}</span>
                  ) : finding.counted === false ? (
                    <span className="text-[0.85rem] text-ink-soft">not counted</span>
                  ) : null}
                </p>
                <F path="findings[].explanation" as="p" className="untrusted max-w-[68ch] leading-relaxed">
                  {orNone(finding.explanation, "")}
                </F>
                <F path="findings[].evidence" as="ul" className="space-y-2">
                  {evidence.map((item, j) => (
                    <F key={j} as="li" path="findings[].evidence[]" className="text-[0.9rem]">
                      <span className="text-ink-soft">
                        <F path="findings[].evidence[].kind" className="untrusted">{orNone(item.kind)}</F>{" "}
                        <F path="findings[].evidence[].location" className="untrusted font-mono text-[0.85em] text-ink">{orNone(item.location)}</F>
                      </span>
                      {item.excerpt ? (
                        <F path="findings[].evidence[].excerpt" as="code" className="untrusted mt-1 block rounded-md bg-ink px-3 py-2 font-mono text-[0.82rem] text-chalk [unicode-bidi:plaintext]">
                          {text(item.excerpt)}
                        </F>
                      ) : (
                        <F path="findings[].evidence[].excerpt" className="ml-2 text-ink-soft">no excerpt</F>
                      )}
                    </F>
                  ))}
                </F>
                <dl className="grid grid-cols-[repeat(auto-fill,minmax(min(8.5rem,100%),1fr))] gap-x-6 text-[0.9rem]">
                  <Fact path="findings[].id" term="ID">{orNone(finding.id)}</Fact>
                  <Fact path="findings[].family" term="Family">{orNone(finding.family)}</Fact>
                  <Fact path="findings[].group" term="Group">{orNone(finding.group)}</Fact>
                  <Fact path="findings[].plugin_id" term="Plugin">{orNone(finding.plugin_id)}</Fact>
                  <Fact path="findings[].plugin_version" term="Version">{orNone(finding.plugin_version)}</Fact>
                  <Fact path="findings[].confidence" term="Confidence">{fixed(finding.confidence)}</Fact>
                  <Fact path="findings[].weight" term="Weight">{fixed(finding.weight)}</Fact>
                  <Fact path="findings[].contribution" term="Contribution">{fixed(finding.contribution)}</Fact>
                  <Fact path="findings[].counted" term="Counted">{yesNo(finding.counted)}</Fact>
                  <Fact path="findings[].suppressed_by" term="Waived by">{orNone(finding.suppressed_by)}</Fact>
                  <Fact path="findings[].in_script" term="In an install script">{yesNo(finding.in_script)}</Fact>
                </dl>
              </div>
            </F>
          );
        })}
      </ol>
    </Part>
  );
}
