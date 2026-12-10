import { InkFilter } from "@/components/checkpoint/InkFilter";
import { Footer } from "@/components/site/Footer";
import { Header } from "@/components/site/Header";
import { Hero } from "./sections/Hero";
import { Walkthrough } from "./sections/Walkthrough";
import { HowItWorks, Decides, Gate, Outcomes, ExitCodes, Limits } from "./sections/Reference";

export function Home() {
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
          <div className="paper perforated">
            <HowItWorks />
            <Decides />
            <Gate />
            <Outcomes />
            <ExitCodes />
            <Limits />
          </div>
        </main>
      </div>
      <Footer />
    </>
  );
}
