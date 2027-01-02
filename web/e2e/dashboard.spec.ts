import { expect, test, type Page } from "@playwright/test";

const now = new Date().toISOString();
// The browser of these tests runs in this time zone, where the day changes before it does in UTC.
const today = new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Kolkata", dateStyle: "short" }).format(new Date(now));
const usage = { calls: 3, inputTokens: 1000, outputTokens: 200, bytes: 900 };
const by = (name: string | null) => ({ name, ...usage, guarded: 1, rerouted: 0, blocked: 1, unguarded: 0 });
const HOSTILE = `<img src=x onerror="document.title='hacked'">${"x".repeat(250)}`;
const summary = {
  ai: {
    outcomes: [{ name: "clean", count: 1 }, { name: "guarded", count: 1 }, { name: "blocked", count: 1 }],
    byDay: [{ day: today, outcome: "clean", count: 1 }, { day: today, outcome: "guarded", count: 1 }, { day: today, outcome: "blocked", count: 1 }],
    usage,
    apps: [by("invoice-bot"), by(HOSTILE), by(null)],
    services: [by("openai")],
    findings: [{ name: "personal.email", count: 2 }],
  },
  packages: { outcomes: [], byDay: [], signals: [] },
  logs: [{ machine: "laptop", at: now, totals: [{ name: "lines", count: 90 }, { name: "not approved", count: 4 }] }],
  machines: [{ name: "laptop", lastSeen: now }, { name: "old", lastSeen: null }],
};
const event = (id: string, fields = {}) => ({
  id, machine: "laptop", at: now, outcome: "guarded", service: "openai", app: "invoice-bot", reason: null, sentTo: "openai",
  findings: [{ name: "personal.email", count: 2 }], answer: { tokens: { input: 100, output: 20 } }, ...fields,
});

const packageCheck = {
  id: "p", machine: "laptop", at: now, outcome: "block", command: "install", manager: "npm", name: "expresz", version: "1.0.0", score: 0.91,
  signals: ["typosquat.name"], dependencies: null, stoppedBy: [], installed: false, error: null,
};

/** Answers like the server; `state` can be changed while the page is open. */
async function serve(page: Page) {
  const state = { loggedIn: false, down: false, asked: [] as string[] };
  await page.route("**/api/**", async (route) => {
    const url = new URL(route.request().url());
    const json = (status: number, body: unknown) => route.fulfill({ status, json: body });
    state.asked.push(url.pathname + url.search);
    if (state.down) return json(500, { error: "the server failed" });
    if (url.pathname === "/api/login") {
      const { password } = route.request().postDataJSON();
      if (password !== "right") return json(401, { error: "wrong user or password" });
      state.loggedIn = true;
      return json(200, { user: "asha" });
    }
    if (!state.loggedIn) return json(401, { error: "log in first" });
    if (url.pathname === "/api/logout") return (state.loggedIn = false), json(200, {});
    if (url.pathname === "/api/me") return json(200, { user: "asha" });
    if (url.pathname === "/api/summary") return json(200, summary);
    if (url.searchParams.get("lane") === "packages") return json(200, { events: [packageCheck], next: null });
    if (url.searchParams.get("before")) return json(200, { events: [event("older", { app: "older-app" })], next: null });
    return json(200, { events: [event("1"), event("2", { app: HOSTILE, outcome: "blocked", reason: "the policy blocks this service" })], next: "1~1" });
  });
  return state;
}
async function login(page: Page) {
  await page.goto("dashboard.html");
  await page.getByLabel("User").fill("asha");
  await page.getByLabel("Password").fill("right");
  await page.getByRole("button", { name: "Log in" }).click();
  await expect(page.getByRole("heading", { name: "What happened to AI calls" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Show older" })).toBeVisible(); // the list came too
}

test("a wrong password is explained, and the right one opens the dashboard", async ({ page }) => {
  await serve(page);
  await page.goto("dashboard.html");
  await page.getByLabel("User").fill("asha");
  await page.getByLabel("Password").fill("wrong");
  await page.getByRole("button", { name: "Log in" }).click();
  await expect(page.getByRole("alert")).toHaveText("This user and password do not match.");
  await login(page);
  await expect(page.getByLabel("Totals")).toContainText("3 AI calls, 1,200 tokens");
  await page.getByRole("button", { name: "Log out" }).click();
  await expect(page.getByLabel("Password")).toBeVisible();
});

test("the chart gives its numbers to a pointer, the keyboard and as a table", async ({ page }) => {
  await serve(page);
  await login(page);
  const last = page.getByRole("group", { name: /AI calls over time/ }).getByRole("button").last();
  await expect(last).toHaveAccessibleName(/Nothing found 1, Guarded 1, Blocked 1/);
  await last.focus();
  await expect(page.locator("strong").first()).toBeVisible();
  await page.getByText("Show as a table").click();
  await expect(page.getByRole("columnheader", { name: "Day" })).toBeVisible();
});

test("the filters are sent to the server", async ({ page }) => {
  const state = await serve(page);
  await login(page);
  state.asked.length = 0;
  await page.getByLabel("Period").selectOption("30");
  await page.getByLabel("Machine", { exact: true }).selectOption("laptop");
  await page.getByLabel("Result").selectOption("blocked");
  await expect.poll(() => state.asked.some((q) => /summary\?days=30.*machine=laptop/.test(q))).toBe(true);
  await expect.poll(() => state.asked.some((q) => /events\?days=30.*machine=laptop.*outcome=blocked/.test(q))).toBe(true);
});

test("older entries are added below", async ({ page }) => {
  await serve(page);
  await login(page);
  await page.getByRole("button", { name: "Show older" }).click();
  await expect(page.getByRole("cell", { name: "older-app" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Show older" })).toHaveCount(0);
});

test("a login that has ended leads back to the login", async ({ page }) => {
  const state = await serve(page);
  await login(page);
  state.loggedIn = false;
  await page.getByLabel("Period").selectOption("90");
  await expect(page.getByRole("alert")).toHaveText("Your login has ended. Log in again.");
});

test("logging out of a login that has ended leads back to the login", async ({ page }) => {
  const state = await serve(page);
  await login(page);
  state.loggedIn = false;
  await page.getByRole("button", { name: "Log out" }).click();
  await expect(page.getByLabel("Password")).toBeVisible();
});

test("when the server fails, the old numbers stay and say so", async ({ page }) => {
  const state = await serve(page);
  await login(page);
  state.down = true;
  await page.getByLabel("Period").selectOption("90");
  await expect(page.getByRole("status")).toContainText("The numbers below can be old.");
  await expect(page.getByLabel("Totals")).toContainText("3 AI calls");
});

test("the package lane lists checks, and says how to get some when there are none", async ({ page }) => {
  await serve(page);
  await login(page);
  await page.getByRole("button", { name: "Packages" }).click();
  await expect(page.getByRole("heading", { name: "No package checks in this period" })).toBeVisible();
  await expect(page.getByRole("cell", { name: "expresz@1.0.0" })).toBeVisible();
});

for (const width of [320, 768, 1280])
  test(`names from machines cannot break the page at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await serve(page);
    await login(page);
    expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0);
    await expect(page).toHaveTitle("Dashboard: BOOM STACK");
    await expect(page.locator("img")).toHaveCount(0);
  });
