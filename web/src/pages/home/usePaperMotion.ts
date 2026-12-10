import type { RefObject } from "react";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import { useGSAP } from "@gsap/react";
import { bandAt } from "./gauge";

gsap.registerPlugin(useGSAP, ScrollTrigger);

// The report acts out what each part of it says, following the scroll both ways:
//  - every heading is printed by a passing print head;
//  - the six steps fill in order, like a progress bar, and step 05 (npm) is the hazard colour;
//  - a scanner beam passes down the four plugins, which come into focus as it reads them;
//  - a needle sweeps the score gauge and lights up the band (and the action) it is in;
//  - the npm command is typed, the gate's protections lock one by one, the dependency count counts;
//  - each real run's score counts up before its verdict is stamped;
//  - `echo $?` follows the exit code being read and says what a pipeline does with it.
// Without motion everything is simply there, finished. These sit below the walkthrough's pin, which
// is created later, so they refresh after it (refreshPriority -1) and measure past its spacer.
const AFTER_PIN = { refreshPriority: -1 } as const;

export function usePaperMotion(scope: RefObject<HTMLElement | null>) {
  useGSAP(
    () => {
      gsap.matchMedia().add("(prefers-reduced-motion: no-preference)", () => {
        const root = scope.current;
        if (!root) return;
        const all = (selector: string, within: ParentNode = root) => [...within.querySelectorAll<HTMLElement>(selector)];
        const one = (selector: string, within: ParentNode = root) => within.querySelector<HTMLElement>(selector);
        const marked = new Set<HTMLElement>();
        const mark = (rows: HTMLElement[], active: HTMLElement | undefined) =>
          rows.forEach((row) => {
            row.toggleAttribute("data-active", row === active);
            if (row === active) marked.add(row);
          });
        const counter = (el: HTMLElement) => {
          const value = Number(el.dataset.count);
          const decimals = Number(el.dataset.decimals ?? 0);
          const state = { v: 0 };
          return gsap.fromTo(
            state,
            { v: 0 },
            { v: value, duration: 0.6, ease: "power2.out", onUpdate: () => void (el.textContent = state.v.toFixed(decimals)) },
          );
        };

        // Headings: the print head moves with the scroll, so scrolling back un-prints the words.
        all("[data-print]").forEach((heading) => {
          const head = one(".print-head", heading);
          const words = one("[data-print-words]", heading);
          if (!head || !words) return;
          gsap
            .timeline({ scrollTrigger: { trigger: heading, start: "top 92%", end: "top 62%", scrub: 0.5, ...AFTER_PIN } })
            .fromTo(head, { autoAlpha: 0 }, { autoAlpha: 1, duration: 0.05 }, 0)
            .fromTo(words, { clipPath: "inset(0 100% 0 0)" }, { clipPath: "inset(0 0% 0 0)", duration: 1, ease: "none" }, 0)
            .fromTo(head, { x: 0 }, { x: () => words.offsetWidth, duration: 1, ease: "none" }, 0)
            .to(head, { autoAlpha: 0, duration: 0.08 }, 0.95);
        });

        // The six steps fill in order as the list scrolls by; each number darkens when its step is reached.
        const steps = one("[data-steps]");
        if (steps) {
          const tl = gsap.timeline({ scrollTrigger: { trigger: steps, start: "top 80%", end: "bottom 65%", scrub: 0.4, ...AFTER_PIN } });
          all(":scope > li", steps).forEach((step, i) => {
            const at = i * 0.6;
            tl.fromTo(one("[data-rule]", step), { scaleX: 0 }, { scaleX: 1, duration: 0.6, ease: "none" }, at);
            tl.fromTo(one("[data-step-num]", step), { color: "var(--color-ink-soft)" }, { color: "var(--color-ink)", duration: 0.1 }, at + 0.5);
          });
        }

        // A scanner beam reads down the plugin grid; each plugin sharpens as the beam reaches it.
        const scan = one("[data-scan]");
        const beam = scan && one("[data-scan-beam]", scan);
        if (scan && beam) {
          const tl = gsap.timeline({
            scrollTrigger: { trigger: scan, start: "top 78%", end: "bottom 50%", scrub: 0.4, invalidateOnRefresh: true, ...AFTER_PIN },
          });
          tl.fromTo(beam, { autoAlpha: 0 }, { autoAlpha: 1, duration: 0.03 }, 0)
            .fromTo(beam, { y: 0 }, { y: () => scan.offsetHeight - 2, duration: 1, ease: "none" }, 0)
            .to(beam, { autoAlpha: 0, duration: 0.03 }, 0.97);
          all("[data-scan-item]", scan).forEach((item) => {
            tl.fromTo(item, { opacity: 0.35 }, { opacity: 1, duration: 0.08 }, item.offsetTop / Math.max(1, scan.offsetHeight));
          });
        }

        // The score gauge: the needle sweeps 0 to 1, the readout names the band and its action, and the
        // band's row in the table lights up.
        const gauge = one("[data-gauge]");
        const needle = gauge && one("[data-needle]", gauge);
        const value = gauge && one("[data-gauge-value]", gauge);
        const band = gauge && one("[data-gauge-band]", gauge);
        const readout = gauge && one("[data-gauge-readout]", gauge);
        if (gauge && needle && value && band && readout) {
          const rows = all("[data-band]");
          let shown = "";
          const show = (score: number) => {
            value.textContent = score.toFixed(2);
            const b = bandAt(score);
            if (b.band === shown) return;
            shown = b.band;
            band.textContent = `${b.band} band, ${b.action}`;
            readout.classList.remove("tone-allow", "tone-warn", "tone-block");
            readout.classList.add(`tone-${b.tone}`);
            mark(rows, rows.find((row) => row.dataset.band === b.band));
          };
          show(0);
          gsap.fromTo(
            needle,
            { x: 0 },
            {
              x: () => needle.parentElement?.offsetWidth ?? 0,
              ease: "none",
              scrollTrigger: {
                trigger: gauge,
                start: "top 80%",
                end: "top 25%",
                scrub: 0.4,
                invalidateOnRefresh: true,
                onUpdate: (self) => show(Math.min(1, self.progress)),
                ...AFTER_PIN,
              },
            },
          );
        }

        // The gate: the command is typed, then each protection locks in turn; the count counts.
        const typed = one("[data-typed] code");
        if (typed) {
          const chars = typed.textContent?.length ?? 40;
          gsap.fromTo(
            typed,
            { clipPath: "inset(0 100% 0 0)" },
            {
              clipPath: "inset(0 0% 0 0)",
              duration: Math.min(1.6, chars * 0.022),
              ease: `steps(${Math.max(1, chars)})`,
              scrollTrigger: { trigger: typed, start: "top 85%", toggleActions: "play none none reset", ...AFTER_PIN },
            },
          );
        }
        const locks = one("[data-locks]");
        if (locks) {
          gsap.fromTo(
            all("[data-lock]", locks),
            { scaleY: 0 },
            {
              scaleY: 1,
              ease: "none",
              stagger: 0.5,
              scrollTrigger: { trigger: locks, start: "top 80%", end: "bottom 60%", scrub: 0.4, ...AFTER_PIN },
            },
          );
        }
        all("[data-count-alone]").forEach((el) => {
          const tween = counter(el).pause(0);
          ScrollTrigger.create({
            trigger: el,
            start: "top 90%",
            onEnter: () => void tween.restart(),
            onLeaveBack: () => void tween.pause(0),
            ...AFTER_PIN,
          });
        });

        // The real runs: row by row, the score counts up and then the verdict is stamped. Scrolling
        // back above the table lifts the stamps off again.
        const outcomes = one("[data-outcomes]");
        if (outcomes) {
          const tl = gsap.timeline({
            scrollTrigger: { trigger: outcomes, start: "top 75%", toggleActions: "play none none reverse", ...AFTER_PIN },
          });
          all("[data-outcome]", outcomes).forEach((row, i) => {
            const at = i * 0.16;
            const count = one("[data-count]", row);
            if (count) tl.add(counter(count), at);
            tl.fromTo(
              one("[data-stamp-in]", row),
              { scale: 1.9, autoAlpha: 0 },
              { scale: 1, autoAlpha: 1, duration: 0.24, ease: "power4.in" },
              at + 0.45,
            );
          });
        }

        // Exit codes: `echo $?` follows the row being read, and says what a pipeline does with it.
        const exits = one("[data-exits]");
        const now = one("[data-exit-now]");
        const says = one("[data-exit-says]");
        if (exits && now && says) {
          const rows = all("[data-exit]", exits);
          let shown = -1;
          const show = (i: number) => {
            if (i === shown || !rows[i]) return;
            shown = i;
            const code = rows[i].dataset.exit ?? "0";
            now.textContent = code;
            says.textContent = code === "0" ? "the pipeline carries on" : "the pipeline stops";
            mark(rows, rows[i]);
          };
          show(0);
          ScrollTrigger.create({
            trigger: exits,
            start: "top 70%",
            end: "bottom 45%",
            onUpdate: (self) => show(Math.min(rows.length - 1, Math.floor(self.progress * rows.length))),
            ...AFTER_PIN,
          });
        }

        return () => marked.forEach((row) => row.removeAttribute("data-active"));
      });
    },
    { scope },
  );
}
