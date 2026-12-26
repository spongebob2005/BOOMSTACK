import { useRef } from "react";
import { InkFilter } from "@/components/checkpoint/InkFilter";
import { Footer } from "@/components/site/Footer";
import { Header } from "@/components/site/Header";
import { Hero } from "./sections/Hero";
import { Walkthrough } from "./sections/Walkthrough";
import { usePaperMotion } from "./usePaperMotion";
import { HowItWorks, Decides, Gate, Outcomes, ExitCodes, AiCalls, Limits } from "./sections/Reference";

export function Home() {
  const paper = useRef<HTMLDivElement>(null);
  usePaperMotion(paper);
  return (
    <>
      <InkFilter />
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50 focus:rounded focus:bg-hazard focus:px-3 focus:py-2 focus:text-ink">
        Skip to content
      </a>
      <div className="floor-grid">
        <Header current="home" />
        <main id="main">
          <Hero />
          <Walkthrough />
          <div ref={paper} className="paper paper-sheet perforated">
            <HowItWorks />
            <Decides />
            <Gate />
            <Outcomes />
            <ExitCodes />
            <AiCalls />
            <Limits />
          </div>
        </main>
      </div>
      <Footer />
    </>
  );
}
