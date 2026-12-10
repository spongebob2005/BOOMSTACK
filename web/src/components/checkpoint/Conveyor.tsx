import { useMemo, useRef, useState, type CSSProperties } from "react";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import { useGSAP } from "@gsap/react";
import { conveyorModel, type ConveyorModel, type Station } from "@/report/conveyor";
import type { Report } from "@/report/types";
import { verdictNotes } from "@/report/verdict";
import { cn } from "@/lib/utils";
import { Stamp } from "./Stamp";

gsap.registerPlugin(useGSAP, ScrollTrigger);

// Motion for everyone who has not asked for less of it, phones included. The same condition is
// written in CSS as motion-safe, so the drawing and the motion always agree.
export const MOTION = "(prefers-reduced-motion: no-preference)";

const LAMP: Record<Station["status"], string> = {
  ok: "bg-allow shadow-[0_0_14px_var(--color-allow)]",
  warn: "bg-warn shadow-[0_0_14px_var(--color-warn)]",
  failed: "bg-block shadow-[0_0_14px_var(--color-block)]",
  skipped: "",
  disabled: "",
  other: "",
};
const WORD: Record<Station["status"], string> = {
  ok: "tone-allow",
  warn: "tone-warn",
  failed: "tone-block",
  skipped: "tone-other",
  disabled: "tone-other",
  other: "tone-other",
};

type Step = number | "start" | "done";

const TRAVEL = 90; // px of belt that slides past per station

interface Props {
  report: Report;
  // scroll: the crate follows the page's scroll, and `pin` is held in place meanwhile.
  // ride: the crate rides once each time the report changes.
  mode: "scroll" | "ride";
  // The element held in place while scrolling (scroll mode waits until it exists).
  pin?: HTMLElement | null;
}

export function Conveyor({ report, mode, pin }: Props) {
  const model = useMemo(() => conveyorModel(report), [report]);
  const root = useRef<HTMLDivElement>(null);
  const [step, setStep] = useState<Step>("done");

  useGSAP(
    () => {
      gsap.matchMedia().add(MOTION, () => {
        const el = root.current;
        if (!el || model.stages.length === 0 || (mode === "scroll" && !pin)) return;
        setStep("start");
        const tl = buildTimeline(el, model, setStep, mode === "scroll" && pin ? scrollVars(pin) : {});
        // A ride takes about three seconds, however many stations the report has.
        if (mode === "ride") tl.timeScale(Math.max(1, tl.duration() / 3)).play();
        // Rebuilt mid-pin (the run changed while the page sits inside the walkthrough): measure the
        // new trigger and put the playhead where the scroll already is, before the next scroll event.
        const trigger = tl.scrollTrigger;
        if (trigger) {
          ScrollTrigger.refresh();
          tl.progress(trigger.progress);
        }
        return () => setStep("done");
      });
    },
    { scope: root, dependencies: [model, mode, pin], revertOnUpdate: true },
  );

  const n = model.stages.length;
  const columns: CSSProperties = { gridTemplateColumns: `repeat(${Math.max(n, 1)}, minmax(0, 1fr))` };
  const at = (i: number) => `${((i + 0.5) / Math.max(n, 1)) * 100}%`;
  const current = typeof step === "number" ? model.stages[step] : null;
  const notes = verdictNotes(report).filter((note) => !note.startsWith("Rule "));

  return (
    <div ref={root} className="overflow-x-clip">
      {/* With motion: the belt (on phones without the names under each post, which the readout
          gives instead). Screen readers get the list below. */}
      <div className="hidden motion-safe:block" aria-hidden="true">
        <div data-track className="relative mt-8 h-[8rem] md:mt-12 md:h-[13.5rem]">
          <ol className="absolute inset-0 grid" style={columns}>
            {model.stages.map((stage, i) => {
              const dim = stage.light === "none" && i > model.stop;
              return (
                <li key={stage.key} data-post className="relative flex flex-col items-center">
                  <span className="relative mt-2 grid size-3.5 place-items-center">
                    <span
                      className={cn(
                        "absolute inset-0 rounded-full border border-steel-light",
                        (stage.status === "skipped" || stage.status === "disabled") && "border-dashed",
                      )}
                    />
                    {stage.light !== "none" && LAMP[stage.status] && (
                      <span data-lamp={stage.light} className={cn("absolute inset-0 rounded-full", LAMP[stage.status])} />
                    )}
                  </span>
                  <span className={cn("h-[4.6rem] w-px", dim ? "bg-steel/60" : "bg-gradient-to-b from-steel-light to-transparent")} />
                  <span className={cn("absolute top-[8.7rem] px-1 text-center max-md:hidden text-[0.82rem] font-semibold leading-tight", dim ? "text-steel-light" : "text-chalk")}>
                    {stage.label}
                  </span>
                  <span data-word={stage.light} className={cn("absolute top-[10.1rem] text-[0.75rem] max-md:hidden", dim ? "text-steel-light" : WORD[stage.status])}>
                    {stage.word}
                  </span>
                </li>
              );
            })}
          </ol>

          <div className="tread absolute inset-x-0 top-[6.4rem] h-3.5 overflow-hidden rounded-full">
            <div data-tread className="tread-stripes absolute inset-y-0 left-0 will-change-transform" style={{ width: `calc(100% + ${TRAVEL * (model.stop + 1)}px)` }} />
          </div>

          {/* The gate, just after Policy: the logo's arch with a hazard shutter. */}
          <div
            className="absolute top-[1.2rem] h-[5.3rem] w-8 -translate-x-1/2 overflow-hidden rounded-t-xl border-x-4 border-t-4 border-chalk md:w-12 md:border-x-[6px] md:border-t-[6px]"
            style={{ left: `${((model.gate + 1) / Math.max(n, 1)) * 100}%` }}
          >
            <div data-shutter className={cn("hazard h-full w-full will-change-transform", model.gateOpen && "-translate-y-full")} />
          </div>

          <div data-crate className={cn("absolute top-[3.6rem] w-10 -translate-x-1/2 will-change-transform md:w-14", !model.gateOpen && "-ml-[22px]")} style={{ left: at(model.stop) }}>
            <div className="grid gap-[3px]">
              <span className="h-[0.8rem] rounded-[3px] bg-chalk" />
              <span className="h-[0.8rem] rounded-[3px] bg-chalk/80" />
              <span className="h-[0.8rem] rounded-[3px] bg-chalk/60" />
            </div>
          </div>
        </div>

        <div className="relative mt-2 grid min-h-[9rem] grid-cols-[minmax(0,1fr)] content-start items-start gap-x-6 gap-y-1 border-t border-steel pt-4 md:grid-cols-[8.5rem_minmax(0,1fr)] md:pt-6">
          <p data-readout className="tabular pt-1.5 text-sm font-medium text-fog">
            {typeof step === "number" ? `Station ${String(step + 1).padStart(2, "0")} of ${n}` : step === "start" ? "At the entrance" : "Verdict"}
          </p>
          <div className="max-w-[60ch] md:pr-44">
            {current ? (
              <>
                <p className="text-xl font-bold [font-stretch:85%] md:text-2xl">
                  {current.label} <span className={cn("ml-2 text-base font-medium", WORD[current.status])}>{current.word}</span>
                </p>
                <p className="untrusted mt-2 line-clamp-3 font-mono text-sm text-fog md:line-clamp-none md:text-[0.95rem]">{current.detail}</p>
              </>
            ) : step === "start" ? (
              <p className="text-xl font-bold text-fog [font-stretch:85%] md:text-2xl">{mode === "scroll" ? "Scroll to send the package through." : "The package arrives."}</p>
            ) : (
              <Summary report={report} notes={notes} />
            )}
          </div>
          {/* Phones: the stamp lands on the left of the belt, clear of the crate; wide screens: beside the readout. */}
          <div data-stamp className="pointer-events-none absolute bottom-full left-0 mb-1 md:bottom-auto md:left-auto md:right-2 md:top-5 md:mb-0">
            <Stamp report={report} size="lg" className="max-md:text-[2.4rem]" />
          </div>
        </div>
      </div>

      {/* Phones, reduced motion and screen readers: the same stations as a list. */}
      <div className="motion-safe:sr-only">
        <ol className="mt-8 border-l border-steel" aria-label="Inspection stages">
          {model.stages.map((stage) => (
            <li key={stage.key} className="relative pb-6 pl-6">
              <span
                className={cn(
                  "absolute -left-[0.45rem] top-1.5 size-3.5 rounded-full border border-steel-light bg-bay",
                  stage.light !== "none" && LAMP[stage.status],
                  (stage.status === "skipped" || stage.status === "disabled") && "border-dashed",
                )}
                aria-hidden="true"
              />
              <p className="font-semibold">
                {stage.label} <span className={cn("ml-1 text-sm font-normal", WORD[stage.status])}>{stage.word}</span>
              </p>
              {stage.detail && <p className="untrusted mt-1 font-mono text-sm text-fog">{stage.detail}</p>}
            </li>
          ))}
        </ol>
        <div className="mt-2 flex flex-col items-start gap-4">
          <Stamp report={report} size="md" />
          <div className="min-w-0 flex-1">
            <Summary report={report} notes={notes} />
          </div>
        </div>
      </div>
    </div>
  );
}

function Summary({ report, notes }: { report: Report; notes: string[] }) {
  const score = typeof report.risk?.score === "number" ? report.risk.score : NaN;
  const decision = report.decision ?? {};
  return (
    <div className="space-y-1.5">
      <p className="text-lg">
        Score {Number.isFinite(score) ? score.toFixed(2) : "not given"}, band <span className="untrusted">{String(report.risk?.band ?? "not given")}</span>.
        {decision.rule_id ? (
          <>
            {" "}
            Decided by the rule <code translate="no" className="untrusted font-mono text-[0.9em] md:whitespace-nowrap">{decision.rule_id}</code>.
          </>
        ) : null}
      </p>
      {notes.map((note) => (
        <p key={note} className="text-fog">
          {note}
        </p>
      ))}
    </div>
  );
}

function scrollVars(trigger: HTMLElement): gsap.TimelineVars {
  return {
    scrollTrigger: {
      trigger,
      start: "top top",
      end: () => `+=${window.innerHeight * 2.6}`,
      pin: true,
      scrub: 0.5,
      invalidateOnRefresh: true,
    },
  };
}

// One pass of the package through the checkpoint. Labels s0..sN mark each arrival; "done" is the stamp.
function buildTimeline(el: HTMLElement, model: ConveyorModel, onStep: (step: Step) => void, vars: gsap.TimelineVars) {
  const track = el.querySelector<HTMLElement>("[data-track]")!;
  const posts = gsap.utils.toArray<HTMLElement>("[data-post]", el);
  const crate = el.querySelector<HTMLElement>("[data-crate]");
  const shutter = el.querySelector<HTMLElement>("[data-shutter]");
  const lamp = (i: number) => posts[i]?.querySelector<HTMLElement>("[data-lamp]");
  const word = (i: number) => posts[i]?.querySelector<HTMLElement>("[data-word]");
  const centre = (i: number) => {
    const t = track.getBoundingClientRect();
    const p = posts[i].getBoundingClientRect();
    return p.left + p.width / 2 - t.left;
  };
  // The crate is drawn at its stop; the timeline moves it relative to there.
  const offset = (i: number) => centre(i) - centre(model.stop);
  const blocked = !model.gateOpen;

  const travelLamps = model.stages.flatMap((s, i) => (s.light === "travel" ? [lamp(i), word(i)] : []));
  const endLamps = model.stages.flatMap((s, i) => (s.light === "end" ? [lamp(i), word(i)] : []));
  gsap.set(crate, { marginLeft: 0 });
  gsap.set([...travelLamps, ...endLamps].filter(Boolean), { autoAlpha: 0 });
  gsap.set("[data-lamp]", { scale: 0.4 });
  gsap.set("[data-stamp]", { autoAlpha: 0 });
  if (blocked) gsap.set(shutter, { yPercent: -100 });

  let last: Step | null = null;
  const step = (next: Step) => {
    if (next !== last) onStep((last = next));
  };
  const tl = gsap.timeline({
    defaults: { ease: "power2.inOut" },
    ...vars,
    paused: !vars.scrollTrigger,
    // The readout follows the playhead, not the scrollbar, so it never runs ahead of the crate.
    onUpdate: () => {
      const time = tl.time();
      if (tl.labels.done !== undefined && time >= tl.labels.done) return step("done");
      let index = -1;
      for (let i = 0; i <= model.stop; i++) if (time >= tl.labels[`s${i}`] - 0.05) index = i;
      step(index < 0 ? "start" : index);
    },
  });

  tl.set(crate, { x: () => offset(0) - 120 });
  for (let i = 0; i <= model.stop; i++) {
    tl.to(crate, { x: () => offset(i), duration: i === 0 ? 0.6 : 0.8 });
    tl.addLabel(`s${i}`);
    if (model.stages[i].light === "travel") {
      tl.to(lamp(i) ?? {}, { autoAlpha: 1, scale: 1, duration: 0.2, ease: "back.out(3)" });
      tl.to(word(i) ?? {}, { autoAlpha: 1, duration: 0.2, ease: "none" }, "<");
    }
    tl.to({}, { duration: 0.35 });
  }
  tl.fromTo("[data-tread]", { x: 0 }, { x: -TRAVEL * (model.stop + 1), ease: "none", duration: tl.duration() }, 0);
  if (blocked) {
    tl.to(shutter, { yPercent: 0, duration: 0.45, ease: "power3.in" });
    tl.to(crate, { x: () => offset(model.stop) - 22, duration: 0.3, ease: "power2.out" }, "<0.3");
  }
  const ends = endLamps.filter(Boolean);
  if (ends.length) tl.to(ends, { autoAlpha: 1, scale: 1, duration: 0.2, ease: "back.out(3)" });
  tl.fromTo("[data-stamp]", { autoAlpha: 0, scale: 1.9, rotation: -20 }, { autoAlpha: 1, scale: 1, rotation: 0, duration: 0.3, ease: "power4.in" });
  tl.addLabel("done");
  tl.to({}, { duration: 0.9 });
  return tl;
}
