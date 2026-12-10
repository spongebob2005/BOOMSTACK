import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@/fonts";
import "@/styles.css";
import { Viewer } from "./Viewer";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Viewer />
  </StrictMode>,
);
