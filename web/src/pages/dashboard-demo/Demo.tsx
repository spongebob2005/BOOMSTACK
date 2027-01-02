import { useState } from "react";
import { Footer } from "@/components/site/Footer";
import { Header } from "@/components/site/Header";
import { Dashboard } from "../dashboard/Dashboard";
import { example } from "./example";

const GUIDE = "https://github.com/spongebob2005/BOOMSTACK/blob/main/docs/dashboard.md";

export function Demo() {
  const [source] = useState(example);
  return (
    <>
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50 focus:rounded focus:bg-hazard focus:px-3 focus:py-2 focus:text-ink">
        Skip to content
      </a>
      <div className="floor-grid">
        <Header current="dashboard" />
        <Dashboard source={source}>
          {(lanes, body) => (
            <main id="main" className="mx-auto max-w-304 px-6 pb-20 pt-8 md:px-10">
              <h1 className="max-w-[20ch] text-[clamp(2rem,1.3rem+2.4vw,3.3rem)] font-bold leading-[0.95] tracking-[-0.02em] text-balance font-stretch-82%">
                See which AI your apps use, and what was kept back.
              </h1>
              <p className="mt-5 max-w-[62ch] text-lg leading-relaxed text-fog">
                The dashboard collects AI calls and package checks from your machines. Prompts, answers and the sensitive values themselves are never sent to it.
              </p>
              <p role="note" className="mt-6 max-w-[75ch] rounded-lg border border-hazard bg-bay-deep px-5 py-4 leading-relaxed">
                <strong>This is example data.</strong> The people, machines and calls are made up. The package scores are from real scans, and <code translate="no">nx</code> is a harmless tool that the scanner blocks by mistake. Your own dashboard runs on your server, behind a login:{" "}
                <a href={GUIDE} className="font-medium underline underline-offset-4 hover:no-underline">how to set it up</a>.
              </p>
              <div className="mt-8">{lanes}</div>
              {body}
            </main>
          )}
        </Dashboard>
      </div>
      <Footer />
    </>
  );
}
