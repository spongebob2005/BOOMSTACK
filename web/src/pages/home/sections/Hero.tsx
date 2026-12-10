import { useRef } from "react";
import gsap from "gsap";
import { useGSAP } from "@gsap/react";
import { Slip } from "@/components/checkpoint/Slip";
import { Code } from "@/components/site/Code";
import { samples } from "@/report/samples";

const blocked = samples.find((s) => s.id === "install-script")!;

export function Hero() {
  const root = useRef<HTMLDivElement>(null);

  // One load sequence: the words rise, the slip slides in, then the stamp lands on it.
  useGSAP(
    () => {
      gsap.matchMedia().add("(prefers-reduced-motion: no-preference)", () => {
        gsap
          .timeline({ delay: 0.1 })
          .from("[data-rise]", { y: 24, autoAlpha: 0, duration: 0.7, ease: "power3.out", stagger: 0.08 })
          .from("[data-slip]", { y: 40, rotation: 4, autoAlpha: 0, duration: 0.8, ease: "power3.out" }, 0.25)
          .from("[data-slip-stamp]", { scale: 1.9, rotation: -18, autoAlpha: 0, duration: 0.28, ease: "power4.in" }, "+=0.1");
      });
    },
    { scope: root },
  );

  return (
    <div ref={root} className="mx-auto grid overflow-x-clip max-w-[76rem] grid-cols-[minmax(0,1fr)] items-center gap-x-12 gap-y-16 px-6 pb-24 pt-14 md:px-10 md:pt-20 lg:grid-cols-[minmax(0,1fr)_20rem]">
      <div>
        <h1 data-rise className="max-w-[13ch] text-[clamp(3rem,1.2rem+7.4vw,7.4rem)] font-extrabold leading-[0.92] tracking-[-0.025em] text-balance [font-stretch:78%]">
          Check an npm package before you install it.
        </h1>
        <p data-rise className="mt-8 max-w-[56ch] text-lg leading-relaxed text-fog md:text-xl">
          BOOM STACK stands in front of npm. It downloads the exact version, checks its hash against the registry, reads its
          code without running it and decides: allow, warn or block. Only then does npm install it, with install scripts
          turned off.
        </p>
        <div data-rise className="mt-8">
          <Code command="boomstack install npm express@5.2.1 --execute" />
        </div>
        <div data-rise className="mt-5 flex flex-wrap items-center gap-3">
          <a href="#how" className="inline-flex min-h-12 items-center rounded-full bg-hazard px-6 font-semibold text-ink transition-[scale] duration-150 active:scale-[0.97]">
            See how it works
          </a>
          <a href="report.html" className="inline-flex min-h-12 items-center rounded-full border border-steel-light px-6 font-medium text-chalk transition-[border-color,scale] duration-150 hover:border-chalk active:scale-[0.97]">
            Open the report viewer
          </a>
        </div>
      </div>
      <Slip report={blocked.report} className="justify-self-center lg:justify-self-end" />
    </div>
  );
}
