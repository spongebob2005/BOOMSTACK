import { defineConfig, devices } from "@playwright/test";

// The built dashboard page with made-up answers of the server. dashboard/test/ tests the server.
export default defineConfig({
  testDir: "e2e",
  testMatch: "dashboard.spec.ts",
  fullyParallel: true,
  reporter: [["list"]],
  use: { baseURL: "http://127.0.0.1:4174/", ...devices["Desktop Chrome"], timezoneId: "Asia/Kolkata" },
  webServer: {
    command: "npm run build:dashboard && vite preview --config vite.dashboard.config.ts --port 4174 --strictPort --host 127.0.0.1",
    url: "http://127.0.0.1:4174/dashboard.html",
    reuseExistingServer: !process.env.CI,
    timeout: 120_000,
  },
});
