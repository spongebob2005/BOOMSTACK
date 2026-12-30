import { defineConfig, devices } from "@playwright/test";

// End-to-end checks run against the built site (`vite preview`), with the CSP in force.
export default defineConfig({
  testDir: "e2e",
  testIgnore: "dashboard.spec.ts", // it has a configuration of its own
  timeout: 60_000,
  fullyParallel: true,
  reporter: [["list"]],
  use: { baseURL: "http://127.0.0.1:4173/", ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 } },
  webServer: {
    command: "npm run build && npm run preview -- --host 127.0.0.1",
    url: "http://127.0.0.1:4173/",
    reuseExistingServer: !process.env.CI,
    timeout: 180_000,
  },
});
