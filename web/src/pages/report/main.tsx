import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@/fonts";
import "@/styles.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <main />
  </StrictMode>,
);
