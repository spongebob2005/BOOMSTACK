import type { Report } from "@/report/types";
import { Badge, F, Note, Part, ms, obj, orNone } from "./kit";

const PLUGIN_WORDS: Record<string, [string, string]> = {
  finding: ["found something", "warn"],
  no_finding: ["nothing found", "allow"],
  skipped: ["skipped", "other"],
  error: ["error", "block"],
};

export function Checks({ report }: { report: Report }) {
  if (!Array.isArray(report.plugins)) {
    return (
      <Part id="rec-checks" path="plugins" title="Plugins">
        <Note>The plugin list is not in this report.</Note>
      </Part>
    );
  }
  const plugins = report.plugins.map(obj);
  if (!plugins.length) {
    return (
      <Part id="rec-checks" path="plugins" title="Plugins">
        <Note>No plugin ran, so nothing was checked by a plugin.</Note>
      </Part>
    );
  }
  return (
    <Part id="rec-checks" path="plugins" title="Plugins">
      <Note>A required plugin that fails makes the risk unknown. An optional one that is skipped is listed under what was not checked.</Note>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-[0.95rem] md:min-w-[40rem]">
          <thead className="text-ink-soft">
            <tr className="border-b border-paper-line">
              {["Plugin", "Version", "Kind", "Result", "Time", "Error"].map((h) => (
                <th key={h} scope="col" className="py-2 pr-4 font-medium">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="tabular">
            {plugins.map((plugin, i) => {
              const status = typeof plugin.status === "string" && Object.hasOwn(PLUGIN_WORDS, plugin.status) ? PLUGIN_WORDS[plugin.status] : null;
              return (
                <F key={i} as="tr" path="plugins[]" className="border-b border-paper-line align-top last:border-0">
                  <th scope="row" className="py-2.5 pr-4">
                    <F path="plugins[].id" as="code" className="font-mono font-medium [overflow-wrap:break-word] text-[0.85rem]">{orNone(plugin.id)}</F>
                  </th>
                  <F as="td" path="plugins[].version" className="untrusted py-2.5 pr-4">{orNone(plugin.version)}</F>
                  <F as="td" path="plugins[].mandatory" className="py-2.5 pr-4">
                    {plugin.mandatory === true ? "required" : plugin.mandatory === false ? "optional" : orNone(plugin.mandatory)}
                  </F>
                  <td className="py-2.5 pr-4">
                    <Badge path="plugins[].status" tone={status ? status[1] : "other"}>{status ? status[0] : orNone(plugin.status)}</Badge>
                  </td>
                  <F as="td" path="plugins[].duration_ms" className="whitespace-nowrap py-2.5 pr-4">{ms(plugin.duration_ms)}</F>
                  <F as="td" path="plugins[].error" className="untrusted py-2.5">{orNone(plugin.error)}</F>
                </F>
              );
            })}
          </tbody>
        </table>
      </div>
    </Part>
  );
}
