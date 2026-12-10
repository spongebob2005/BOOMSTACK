import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import type { Plugin } from "vite";
import { defineConfig } from "vitest/config";

// Nothing loads from another site: scripts, styles and fonts all come from this site.
export const CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; " +
  "connect-src 'self'; base-uri 'none'; form-action 'none'";

// The policy goes into the built pages only: the dev server needs inline scripts for hot reload.
function contentSecurityPolicy(): Plugin {
  return {
    name: "boomstack-csp",
    apply: "build",
    transformIndexHtml: (html) =>
      html.replace("<head>", `<head>\n    <meta http-equiv="Content-Security-Policy" content="${CSP}">`),
  };
}

export default defineConfig({
  base: "./",
  plugins: [react(), tailwindcss(), contentSecurityPolicy()],
  resolve: { alias: { "@": path.resolve(__dirname, "./src") } },
  build: {
    assetsInlineLimit: 0, // fonts as files, never data: URLs the CSP would refuse
    rollupOptions: {
      input: {
        index: path.resolve(__dirname, "index.html"),
        report: path.resolve(__dirname, "report.html"),
      },
    },
  },
  test: { include: ["src/**/*.test.ts"] },
});
