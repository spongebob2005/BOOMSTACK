import { useEffect, useState, type ChangeEvent } from "react";
import { Conveyor } from "@/components/checkpoint/Conveyor";
import { InkFilter } from "@/components/checkpoint/InkFilter";
import { Footer } from "@/components/site/Footer";
import { Header } from "@/components/site/Header";
import { stampWord } from "@/report/conveyor";
import { samples } from "@/report/samples";
import type { Report } from "@/report/types";
import { OPEN_A_REPORT, validateReport } from "@/report/validate";
import { commandLine } from "@/report/verdict";
import { cn } from "@/lib/utils";
import { Checks } from "./record/Checks";
import { Features } from "./record/Features";
import { Findings } from "./record/Findings";
import { Install } from "./record/Install";
import { Limitations } from "./record/Limitations";
import { Package } from "./record/Package";
import { Pipeline } from "./record/Pipeline";
import { Raw } from "./record/Raw";
import { Risk } from "./record/Risk";
import { Summary } from "./record/Summary";

const MAX_FILE_BYTES = 5 * 1024 * 1024;
const REPORT_FORMAT = "https://github.com/spongebob2005/BOOM-STACK/blob/main/docs/report-v1.md";

interface Shown {
  id: string; // a sample id, or "file"
  report: Report;
  title: string;
  note: string;
}

const fromSample = (id: string): Shown | null => {
  const sample = samples.find((s) => s.id === id);
  return sample ? { id: sample.id, report: sample.report, title: sample.title, note: sample.note } : null;
};
// Sample ids are plain ASCII, so the hash is compared as written: decoding would throw on a mangled "%".
const fromHash = () => fromSample(window.location.hash.slice(1));

export function Viewer() {
  const [shown, setShown] = useState<Shown>(() => fromHash() ?? fromSample(samples[0].id)!);
  const [error, setError] = useState<string | null>(null);
  const [announced, setAnnounced] = useState(false); // nothing to announce on first load

  // The address names the sample, so a link like report.html#typosquat opens it.
  useEffect(() => {
    const onHash = () => {
      const next = fromHash();
      if (next) {
        setShown(next);
        setAnnounced(true);
        setError(null);
      }
    };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  const pick = (id: string) => {
    const next = fromSample(id);
    if (!next) return;
    window.history.replaceState(null, "", `#${id}`);
    setShown(next);
    setAnnounced(true);
    setError(null);
  };

  // The file is read here, in the browser. It is never sent anywhere.
  const open = (event: ChangeEvent<HTMLInputElement>) => {
    const input = event.currentTarget;
    const file = input.files?.[0];
    input.value = ""; // so picking the same file again still reads it
    if (!file) return;
    if (file.size > MAX_FILE_BYTES) {
      setError(`This file is larger than 5 MB, so it was not opened: reports are much smaller. ${OPEN_A_REPORT}`);
      return;
    }
    const reader = new FileReader();
    reader.onerror = () => setError("This file could not be read. Choose it again, and check that it is still where you left it.");
    reader.onload = () => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(String(reader.result));
      } catch {
        setError(`This file is not JSON, so it cannot be a report. ${OPEN_A_REPORT}`);
        return;
      }
      const problem = validateReport(parsed);
      if (problem) {
        setError(problem);
        return;
      }
      window.history.replaceState(null, "", window.location.pathname);
      setShown({ id: "file", report: parsed as Report, title: file.name, note: "Opened from your computer. It was read in this browser and not uploaded." });
      setAnnounced(true);
      setError(null);
    };
    reader.readAsText(file);
  };

  const { report } = shown;
  return (
    <>
      <InkFilter />
      <a href="#record" className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50 focus:rounded focus:bg-hazard focus:px-3 focus:py-2 focus:text-ink">
        Skip to the report
      </a>
      <div className="floor-grid">
        <Header current="report" />
        <main>
          <div className="mx-auto max-w-[76rem] px-6 pb-16 pt-10 md:px-10 md:pt-14">
            <h1 className="text-[clamp(2.4rem,1.4rem+3.6vw,4.4rem)] font-extrabold leading-[0.95] tracking-[-0.02em] [font-stretch:78%]">Report viewer</h1>
            <p className="mt-4 max-w-[60ch] text-lg leading-relaxed text-fog">
              Pick a real run, or open a <code translate="no" className="font-mono text-[0.9em] text-chalk">--json-out</code> file of your own. The file is read in your
              browser and never uploaded.
            </p>

            <div className="mt-8 flex flex-wrap items-center gap-2" role="group" aria-label="Example runs">
              {samples.map((sample) => {
                const { tone } = stampWord(sample.report);
                const pressed = shown.id === sample.id;
                return (
                  <button
                    key={sample.id}
                    type="button"
                    aria-pressed={pressed}
                    onClick={() => pick(sample.id)}
                    className={cn(
                      "inline-flex min-h-11 items-center gap-2.5 rounded-full border px-4 text-[0.92rem] transition-[background-color,border-color,color,scale] duration-150 active:scale-[0.97]",
                      pressed ? "border-chalk bg-chalk text-ink" : "border-steel-light text-fog hover:border-chalk hover:text-chalk",
                    )}
                  >
                    <span aria-hidden="true" className={cn("size-2.5 rounded-full bg-current", pressed ? "" : `tone-${tone}`)} />
                    {sample.title}
                  </button>
                );
              })}
              <label className="inline-flex min-h-11 cursor-pointer items-center rounded-full bg-hazard px-5 text-[0.92rem] font-semibold text-ink transition-[scale] duration-150 active:scale-[0.97] has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-chalk">
                <input type="file" accept=".json,application/json" className="sr-only" onChange={open} />
                Open a report file
              </label>
            </div>
            {/* Both regions stay mounted so screen readers hear each change in them. */}
            <div role="alert">
              {error && <p className="mt-4 w-fit max-w-full rounded-md border border-block bg-bay-deep px-4 py-2.5 text-chalk">{error}</p>}
            </div>
            <p role="status" className="sr-only">
              {announced ? `Showing ${shown.title}.` : ""}
            </p>

            <div className="mt-10">
              <p className="untrusted font-semibold">{shown.title}</p>
              <p className="mt-1 max-w-[62ch] text-fog">{shown.note}</p>
              <p className="mt-4 w-fit max-w-full overflow-x-auto rounded-md border border-steel bg-bay-deep/70 px-4 py-2 font-mono text-sm">
                <span className="text-hazard-ink" aria-hidden="true">$ </span>
                <span className="untrusted">{commandLine(report)}</span>
              </p>
              <Conveyor key={shown.id === "file" ? `file-${shown.title}-${report.generated_at ?? ""}` : shown.id} report={report} mode="ride" />
            </div>
          </div>
        <article id="record" data-record={shown.id} aria-label="Inspection record" className="paper perforated">
          <div className="mx-auto max-w-[76rem] space-y-14 px-6 py-16 md:px-10 md:py-20">
            <Summary report={report} />
            <Pipeline report={report} />
            <Risk report={report} />
            <Findings report={report} />
            <Checks report={report} />
            <Package report={report} />
            <Features report={report} />
            <Install report={report} />
            <Limitations report={report} />
            <Raw report={report} />
            <p className="text-ink-soft">
              Every field is described in the{" "}
              <a href={REPORT_FORMAT} className="font-medium text-ink underline underline-offset-4 hover:no-underline">
                report format, boomstack.report/v1
              </a>
              .
            </p>
          </div>
        </article>
        </main>
      </div>
      <Footer />
    </>
  );
}
