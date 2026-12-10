import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import "@/fonts";
import "@/styles.css";
import { Home } from "./Home";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Home />
  </StrictMode>,
);

// The typefaces change line lengths when they arrive, which moves the pinned walkthrough. Fonts are
// only requested once React has rendered text, so listen for each load rather than fonts.ready.
document.fonts?.addEventListener("loadingdone", () => ScrollTrigger.refresh());
