import { expect, test } from "@playwright/test";
import { expectNoSidewaysScroll, watchErrors } from "./helpers";

test("the home page leads to the dashboard, which says that its data is made up", async ({ page }) => {
  const errors = watchErrors(page);
  const asked: string[] = [];
  page.on("request", (request) => asked.push(request.url()));
  await page.goto("index.html");
  await page.getByRole("link", { name: "Open the dashboard with example data" }).click();
  await expect(page.getByRole("note")).toContainText("This is example data.");
  await expect(page.getByRole("heading", { name: "What happened to AI calls" })).toBeVisible();
  await expect(page.getByRole("banner").getByRole("link", { name: "Dashboard" })).toHaveAttribute("aria-current", "page");
  await expect(page.getByLabel("Password")).toHaveCount(0);
  expect(asked.filter((url) => url.includes("/api/") || !url.startsWith("http://127.0.0.1:4173/"))).toEqual([]);
  expect(errors).toEqual([]);
});

test("filters, lanes and older entries work without a server", async ({ page }) => {
  await page.goto("dashboard-demo.html");
  const rows = page.getByRole("region", { name: "AI calls" }).getByRole("row");
  await page.getByLabel("Period").selectOption("90");
  await page.getByLabel("Result").selectOption("rerouted");
  await expect(rows.nth(1)).toContainText("answered by ollama");
  await page.getByLabel("Result").selectOption("");
  await expect(rows).toHaveCount(26);
  await page.getByRole("button", { name: "Show older" }).click();
  await expect(rows).toHaveCount(51);
  await page.getByRole("button", { name: "Packages" }).click();
  await expect(page.getByRole("heading", { name: "What was decided about packages" })).toBeVisible();
  await expect(page).toHaveURL(/#packages$/);
  await page.reload();
  await expect(page.getByRole("heading", { name: "What was decided about packages" })).toBeVisible();
});

for (const width of [320, 768, 1280])
  test(`the example dashboard fits at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await page.goto("dashboard-demo.html");
    await expect(page.getByRole("heading", { name: "Machines" })).toBeVisible();
    await expectNoSidewaysScroll(page);
    // Columns are out of sight exactly when the page says so.
    const table = page.getByRole("group", { name: "AI calls, table" });
    const hidden = await table.evaluate((el) => el.scrollWidth > el.clientWidth);
    await expect(page.getByText("Scroll the table sideways")).toBeVisible({ visible: hidden });
  });

test("high-contrast mode keeps the bars and the chosen lane", async ({ page }) => {
  await page.emulateMedia({ forcedColors: "active" });
  await page.goto("dashboard-demo.html");
  const bar = page.getByRole("group", { name: /over time\./ }).locator("button span").first();
  await expect(bar).toHaveCSS("background-color", "rgb(95, 120, 148)");
  await expect(page.getByRole("button", { name: "AI calls" })).toHaveCSS("text-decoration-line", "underline");
});
