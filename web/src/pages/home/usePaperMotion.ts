import type { RefObject } from "react";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import { useGSAP } from "@gsap/react";

gsap.registerPlugin(useGSAP, ScrollTrigger);

// The report is printed as it comes into view: a print head passes over each heading and leaves
// the words behind it, ruled lines are drawn in, and the verdicts are stamped. Each plays once.
// Without motion everything is simply there. These sit below the walkthrough's pin, which is
// created later, so they refresh after it (refreshPriority -1) and measure past its spacer.
export function usePaperMotion(scope: RefObject<HTMLElement | null>) {
  useGSAP(
    () => {
      gsap.matchMedia().add("(prefers-reduced-motion: no-preference)", () => {
        gsap.utils.toArray<HTMLElement>("[data-print]").forEach((heading) => {
          const head = heading.querySelector<HTMLElement>(".print-head");
          const words = heading.querySelector<HTMLElement>("[data-print-words]");
          if (!head || !words) return;
          gsap
            .timeline({ scrollTrigger: { trigger: heading, start: "top 85%", once: true, refreshPriority: -1 } })
            .set(head, { autoAlpha: 1 })
            .fromTo(words, { clipPath: "inset(0 100% 0 0)" }, { clipPath: "inset(0 0% 0 0)", duration: 0.75, ease: "power2.inOut" }, 0)
            .fromTo(head, { x: 0 }, { x: () => words.offsetWidth, duration: 0.75, ease: "power2.inOut" }, 0)
            .to(head, { autoAlpha: 0, duration: 0.25 });
        });

        // Each group (the six steps, the outcome verdicts) plays together, one item after another.
        const group = (selector: string, from: gsap.TweenVars, to: gsap.TweenVars, start: string) =>
          gsap.utils.toArray<HTMLElement>(`[data-group]:has(${selector})`).forEach((box) => {
            gsap.fromTo(box.querySelectorAll(selector), from, {
              ...to,
              scrollTrigger: { trigger: box, start, once: true, refreshPriority: -1 },
            });
          });
        group("[data-rule]", { scaleX: 0 }, { scaleX: 1, duration: 0.6, ease: "power3.out", stagger: 0.09 }, "top 85%");
        group(
          "[data-stamp-in]",
          { scale: 1.9, autoAlpha: 0 },
          { scale: 1, autoAlpha: 1, duration: 0.26, ease: "power4.in", stagger: 0.12 },
          "top 75%",
        );
      });
    },
    { scope },
  );
}
