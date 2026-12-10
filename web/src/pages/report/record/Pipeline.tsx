import { STATUS_WORDS } from "@/report/conveyor";
import { STAGE_STATUSES, type Report } from "@/report/types";
import { known } from "@/report/verdict";
import { Badge, F, Part, list, ms, obj, orNone, statusTone } from "./kit";

export function Pipeline({ report }: { report: Report }) {
  const stages = list(report.stages).map(obj);
  return (
    <Part id="rec-pipeline" path="stages" title="Pipeline">
      <div className="overflow-x-auto">
        <table className="w-full text-left text-[0.95rem] md:min-w-[40rem]">
          <thead className="text-ink-soft">
            <tr className="border-b border-paper-line">
              {["Stage", "Status", "What happened", "Time"].map((h) => (
                <th key={h} scope="col" className={`py-2 pr-4 font-medium ${h === "Time" ? "max-md:hidden" : ""}`}>
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="tabular">
            {stages.map((stage, i) => {
              const status = known(stage.status, STAGE_STATUSES);
              return (
                <F key={i} as="tr" path="stages[]" className="border-b border-paper-line align-top last:border-0">
                  <th scope="row" className="py-2.5 pr-4 font-semibold">
                    <F path="stages[].label" className="[overflow-wrap:break-word]">{orNone(stage.label)}</F>{" "}
                    <F path="stages[].id" as="code" className="block [overflow-wrap:break-word] font-mono text-[0.78rem] font-normal text-ink-soft">
                      {orNone(stage.id)}
                    </F>
                    {/* Phones have no Time column: the time sits under the stage instead. */}
                    <span className="block text-[0.78rem] font-normal text-ink-soft md:hidden">{ms(stage.duration_ms)}</span>
                  </th>
                  <td className="py-2.5 pr-4">
                    <Badge path="stages[].status" tone={statusTone(stage.status)}>
                      {status === "other" ? orNone(stage.status) : STATUS_WORDS[status]}
                    </Badge>
                  </td>
                  <F as="td" path="stages[].detail" className="untrusted py-2.5 pr-4 font-mono text-[0.82rem]">
                    {orNone(stage.detail, "")}
                  </F>
                  <F as="td" path="stages[].duration_ms" className="whitespace-nowrap py-2.5 text-right max-md:hidden">
                    {ms(stage.duration_ms)}
                  </F>
                </F>
              );
            })}
          </tbody>
        </table>
      </div>
    </Part>
  );
}
