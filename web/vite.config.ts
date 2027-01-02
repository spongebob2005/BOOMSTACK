import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import type { Plugin, UserConfig } from "vite";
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

// The three Latin font files every page needs start downloading with the HTML, not after the
// script has rendered text, so they are in before the first paint on a slow connection.
const PRELOAD = [/^assets\/bricolage-grotesque-latin-standard-normal-.*\.woff2$/, /^assets\/ibm-plex-mono-latin-[45]00-normal-.*\.woff2$/];
function preloadFonts(): Plugin {
  return {
    name: "boomstack-preload-fonts",
    apply: "build",
    transformIndexHtml: {
      order: "post",
      handler: (html, ctx) => {
        const files = Object.keys(ctx.bundle ?? {}).filter((name) => PRELOAD.some((re) => re.test(name)));
        if (files.length !== 3) throw new Error(`Expected 3 font files to preload, found ${files.length}`);
        const links = files.map((f) => `<link rel="preload" href="./${f}" as="font" type="font/woff2" crossorigin>`).join("\n    ");
        return html.replace("</title>", `</title>\n    ${links}`);
      },
    },
  };
}

// Also used by vite.dashboard.config.ts.
export const shared: UserConfig = {
  base: "./",
  plugins: [react(), tailwindcss(), contentSecurityPolicy(), preloadFonts()],
  resolve: { alias: { "@": path.resolve(import.meta.dirname, "./src") } },
};

export default defineConfig({
  ...shared,
  build: {
    assetsInlineLimit: 0, // fonts as files, never data: URLs the CSP would refuse
    rollupOptions: {
      input: {
        index: path.resolve(import.meta.dirname, "index.html"),
        report: path.resolve(import.meta.dirname, "report.html"),
        demo: path.resolve(import.meta.dirname, "dashboard-demo.html"),
      },
    },
  },
  test: { include: ["src/**/*.test.ts"] },
});
