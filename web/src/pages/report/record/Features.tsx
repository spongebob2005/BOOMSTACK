import type { Report } from "@/report/types";
import { F, Missing, Note, Part, obj, orNone, text } from "./kit";

const lit = (value: unknown) => value === true || (typeof value === "number" && value !== 0);
const shown = (value: unknown) =>
  value === true ? "yes" : value === false ? "no" : value && typeof value === "object" ? JSON.stringify(value) : text(value);

export function Features({ report }: { report: Report }) {
  const features = report.features && typeof report.features === "object" ? report.features : null;
  if (!features) {
    return (
      <Part id="rec-features" path="features" title="Static features">
        <Missing what="The feature list" />
        <Note>The scan stopped before the code was read.</Note>
      </Part>
    );
  }
  // What the code does first (true or non-zero), then what it does not.
  const values = Object.entries(obj(features.values));
  const sorted = [...values.filter(([, v]) => lit(v)), ...values.filter(([, v]) => !lit(v))];
  const set = values.filter(([, v]) => lit(v)).length;
  return (
    <Part id="rec-features" path="features" title="Static features">
      <Note>
        {values.length === 1 ? "1 value" : `${values.length} values`} read from the code without running it (
        <F path="features.schema" as="code" className="untrusted font-mono text-[0.9em] text-ink">{orNone(features.schema)}</F>, extractor{" "}
        <F path="features.extractor_version" className="untrusted">{orNone(features.extractor_version)}</F>). They feed the plugins.
      </Note>
      <details className="group rounded-lg border border-paper-line">
        <summary className="flex min-h-12 cursor-pointer items-center px-4 font-semibold">
          {values.length === 1 ? `Show the value, ${set ? "set" : "not set"}` : `Show all ${values.length} values, ${set} of them set`}
        </summary>
        <F path="features.values" as="dl" className="grid grid-cols-[minmax(0,1fr)] gap-x-8 border-t border-paper-line px-4 py-3 text-[0.88rem] sm:grid-cols-2 lg:grid-cols-3">
          {sorted.map(([name, value]) => (
            <div key={name} className={`flex justify-between gap-3 border-b border-paper-line py-1.5 ${lit(value) ? "font-semibold" : "text-ink-soft"}`}>
              <dt className="untrusted min-w-0 font-mono text-[0.85em] font-medium">{name}</dt>
              <dd className="untrusted tabular max-w-[50%] shrink-0 text-right">{shown(value)}</dd>
            </div>
          ))}
        </F>
      </details>
    </Part>
  );
}
