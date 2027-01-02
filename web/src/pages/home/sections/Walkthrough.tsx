import { useState } from "react";
import { Conveyor } from "@/components/checkpoint/Conveyor";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { samples } from "@/report/samples";

const RUNS = [
  { id: "install-script", tab: "A package with a malicious install script" },
  { id: "install-executed", tab: "express 5.2.1, installed" },
] as const;

export function Walkthrough() {
  // A callback ref, so the conveyor sets up its pin only once the section element exists.
  const [section, setSection] = useState<HTMLElement | null>(null);
  const [id, setId] = useState<string>(RUNS[0].id);
  const sample = samples.find((s) => s.id === id)!;

  return (
    <section ref={setSection} id="walk" aria-labelledby="walk-title" className="flex min-h-svh flex-col justify-center py-6 md:py-10">
      <div className="mx-auto w-full max-w-304 px-6 md:px-10">
        <div className="flex flex-wrap items-end justify-between gap-x-10 gap-y-4">
          <div>
            <h2 id="walk-title" className="text-[clamp(2rem,1.3rem+2.4vw,3.3rem)] font-bold leading-[0.95] tracking-[-0.02em] text-balance font-stretch-82%">
              Follow one package through the checkpoint.
            </h2>
            <p className="mt-3 max-w-[52ch] text-[0.95rem] text-fog md:text-base">{sample.note} Every station shows what that real run reported.</p>
          </div>
          <Tabs value={id} onValueChange={setId} className="max-w-full">
            <TabsList variant="line" aria-label="Choose a run" className="h-auto max-w-full flex-wrap justify-start gap-x-2 gap-y-1 group-data-horizontal/tabs:h-auto">
              {RUNS.map((run) => (
                <TabsTrigger key={run.id} value={run.id} id={`walk-${run.id}`} aria-controls="walk-run" className="h-auto min-h-10 max-w-full flex-none pointer-coarse:min-h-11 whitespace-normal px-3 text-left text-[0.95rem] text-fog data-[state=active]:text-chalk">
                  {run.tab}
                </TabsTrigger>
              ))}
            </TabsList>
          </Tabs>
        </div>
        <div id="walk-run" role="tabpanel" aria-labelledby={`walk-${id}`}>
          <p className="mt-4 w-fit max-w-full overflow-x-auto whitespace-nowrap rounded-md border border-steel bg-bay-deep/70 px-4 py-2 font-mono text-xs md:mt-6 md:text-sm">
            <span className="text-hazard-ink" aria-hidden="true">$ </span>
            {sample.command}
          </p>
          <Conveyor report={sample.report} mode="scroll" pin={section} />
        </div>
      </div>
    </section>
  );
}
