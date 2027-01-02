import path from "node:path";
import { defineConfig } from "vite";
import { shared } from "./vite.config.ts";

// The dashboard with its login: the server in ../dashboard serves it. The website has the same view
// with example data, in dashboard-demo.html.
export default defineConfig({
  ...shared,
  server: { port: 5174, proxy: { "/api": "http://127.0.0.1:8390" } },
  build: {
    outDir: "../dashboard/public",
    emptyOutDir: true,
    assetsInlineLimit: 0,
    rollupOptions: { input: { dashboard: path.resolve(import.meta.dirname, "dashboard.html") } },
  },
});
