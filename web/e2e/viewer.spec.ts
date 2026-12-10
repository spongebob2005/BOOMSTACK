import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import { expectNoSidewaysScroll, watchErrors } from "./helpers";

const read = (path: string) => JSON.parse(readFileSync(fileURLToPath(new URL(path, import.meta.url)), "utf8"));
const FIELDS: string[] = read("../tools/fields.json");
const SAMPLE_IDS = ["install-script", "typosquat", "archive-bomb", "path-traversal", "allowed-scan", "install-dry-run", "install-executed"];
const sample = (id: string) => read(`../src/samples/${id}.json`);

// Whether a report holds a field path such as "findings[].evidence[].excerpt" (null counts as held).
function holds(value: unknown, tokens: string[]): boolean {
  if (tokens.length === 0) return value !== undefined;
  const [head, ...rest] = tokens;
  if (head === "[]") return Array.isArray(value) && value.some((item) => holds(item, rest));
  return value !== null && typeof value === "object" && !Array.isArray(value) && holds((value as Record<string, unknown>)[head], rest);
}
const tokens = (path: string) => path.split(".").flatMap((part) => (part.endsWith("[]") ? [part.slice(0, -2), "[]"] : [part]));

async function openFile(page: Page, name: string, contents: string) {
  await page.getByLabel("Open a report file").setInputFiles({ name, mimeType: "application/json", buffer: Buffer.from(contents) });
}

for (const id of SAMPLE_IDS) {
  test(`${id}: every field the report holds is on the page`, async ({ page }) => {
    const errors = watchErrors(page);
    await page.goto(`report.html#${id}`);
    await expect(page.locator("[data-record]")).toHaveAttribute("data-record", id);
    const shown = new Set(await page.locator("[data-field]").evaluateAll((els) => els.map((el) => el.getAttribute("data-field"))));
    const report = sample(id);
    const missing = FIELDS.filter((path) => holds(report, tokens(path)) && !shown.has(path));
    expect(missing).toEqual([]);
    expect(errors).toEqual([]);
  });
}

test("a report with nothing downloaded says what is not in it", async ({ page }) => {
  await page.goto("report.html");
  const report = { ...sample("archive-bomb"), package: null, features: null, plugins: [], findings: [] };
  await openFile(page, "empty.json", JSON.stringify(report));
  const record = page.locator("[data-record]");
  await expect(record).toHaveAttribute("data-record", "file");
  await expect(record.getByText("The package is not in this report.")).toBeVisible();
  await expect(record.getByText("The feature list is not in this report.")).toBeVisible();
  await expect(record.getByText("No plugin ran, so nothing was checked by a plugin.")).toBeVisible();
  await expect(record.getByRole("heading", { name: "No findings" })).toBeVisible();
});

test.describe("a hostile report on a phone", () => {
  test.use({ viewport: { width: 390, height: 844 } });
  test("is shown as text only, with unknown values as grey words", async ({ page }) => {
    const errors = watchErrors(page);
    await page.goto("report.html");
    const report = sample("install-script");
    report.package.name = '<img src=x onerror="window.__pwned=1">';
    report.findings[0].evidence[0].excerpt = "<script>window.__pwned=2</script> ‮gnp.exe";
    report.findings[0].signal_id = "x".repeat(400);
    report.risk.band = "severe";
    report.stages[0].status = "paused";
    await openFile(page, "hostile.json", JSON.stringify(report));
    await expect(page.locator("[data-record]")).toHaveAttribute("data-record", "file");
    await expect(page.locator("main img, main script")).toHaveCount(0);
    expect(await page.evaluate(() => (window as unknown as { __pwned?: number }).__pwned)).toBeUndefined();
    await expect(page.locator('[data-field="package.name"]')).toContainText('<img src=x onerror="window.__pwned=1">');
    const band = page.locator('[data-field="risk.band"]').first();
    await expect(band).toHaveText("severe");
    await expect(band).toHaveClass(/tone-other/);
    const status = page.locator('[data-record] [data-field="stages[].status"]').first();
    await expect(status).toHaveText("paused");
    await expect(status).toHaveClass(/tone-other/);
    await expectNoSidewaysScroll(page);
    expect(errors).toEqual([]);
  });
});

test("an install that failed after an Allow says so (exit 5)", async ({ page }) => {
  await page.goto("report.html");
  const report = sample("install-executed");
  report.exit_code = 5;
  report.install.post_check.status = "failed";
  await openFile(page, "exit5.json", JSON.stringify(report));
  await expect(page.locator("[data-record]").getByText("Allowed by the policy, but the install failed.").first()).toBeVisible();
});

test("files that are not v1 reports are refused and the shown report stays", async ({ page }) => {
  await page.goto("report.html#typosquat");
  const record = page.locator("[data-record]");
  await expect(record).toHaveAttribute("data-record", "typosquat");
  const cases: [string, string, string][] = [
    ["broken.json", "{ not json", "This file is not JSON, so it cannot be a report. Open the file that boomstack writes with --json-out FILE."],
    ["v2.json", JSON.stringify({ ...sample("typosquat"), schema: "boomstack.report/v2" }), "This page reads boomstack.report/v1, and this file is boomstack.report/v2. Open a report from a BOOM STACK that writes v1."],
    ["array.json", "[1, 2]", "This file is not a report: it does not hold a JSON object. Open the file that boomstack writes with --json-out FILE."],
  ];
  for (const [name, contents, message] of cases) {
    await openFile(page, name, contents);
    await expect(page.getByRole("alert")).toHaveText(message);
    await expect(record).toHaveAttribute("data-record", "typosquat");
  }
});

test("report.html#install-executed rides the crate to Install gate", async ({ page }) => {
  await page.goto("report.html#install-executed");
  await expect(page.locator("[data-readout]")).toHaveText("Verdict", { timeout: 8000 });
  const [crate, post] = await Promise.all([
    page.locator("[data-crate]").boundingBox(),
    page.locator('[data-post]:has-text("Install gate") > span').first().boundingBox(),
  ]);
  expect(Math.abs(crate!.x + crate!.width / 2 - (post!.x + post!.width / 2))).toBeLessThan(6);
  await expect(page.getByRole("button", { name: "express 5.2.1, installed" })).toHaveAttribute("aria-pressed", "true");
});

test("picking a sample updates the address, and the address picks the sample", async ({ page }) => {
  await page.goto("report.html");
  await page.getByRole("button", { name: "Archive too big to finish" }).click();
  await expect(page).toHaveURL(/#archive-bomb$/);
  await expect(page.locator("[data-record]")).toHaveAttribute("data-record", "archive-bomb");
  await page.goto("report.html#allowed-scan");
  await expect(page.locator("[data-record]")).toHaveAttribute("data-record", "allowed-scan");
});

// The worst realistic report (e2e/fixtures/worst-case.json): 214-character scoped names, Windows
// paths with diacritics, 200-character minified excerpts, 60 findings, 300 features, a score
// outside 0..1 and an unknown exit code. Nothing may scroll sideways or squeeze a value to a sliver.
for (const [width, rootSize] of [[320, "100%"], [1440, "200%"]] as const) {
  test(`the worst-case report holds up at ${width}px with text at ${rootSize}`, async ({ page }) => {
    const errors = watchErrors(page);
    await page.setViewportSize({ width, height: 900 });
    await page.goto("report.html");
    await page.evaluate((size) => (document.documentElement.style.fontSize = size), rootSize);
    await openFile(page, "worst-case.json", readFileSync(fileURLToPath(new URL("fixtures/worst-case.json", import.meta.url)), "utf8"));
    await expect(page.locator("[data-record]")).toHaveAttribute("data-record", "file");
    await expectNoSidewaysScroll(page);
    // A short value (a number, "yes", "none") broken over several lines means its column was squeezed.
    const squeezed = await page.locator("[data-record] dd").evaluateAll((els) =>
      els.filter((el) => {
        const value = el.textContent ?? "";
        if (!value || value.length > 12 || !el.checkVisibility()) return false;
        const lines = new Set<number>();
        const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
        for (let node = walker.nextNode(); node; node = walker.nextNode()) {
          const range = document.createRange();
          range.selectNodeContents(node);
          for (const rect of range.getClientRects()) lines.add(Math.round(rect.top));
        }
        return lines.size > 1;
      }).map((el) => `${el.getAttribute("data-field")}: ${el.textContent}`),
    );
    expect(squeezed).toEqual([]);
    await expect(page.locator('[data-record] [data-field="risk.score"]')).toHaveText("1.70");
    expect(errors).toEqual([]);
  });
}

test("counts of one read in the singular", async ({ page }) => {
  await page.goto("report.html");
  await openFile(page, "one.json", readFileSync(fileURLToPath(new URL("fixtures/one.json", import.meta.url)), "utf8"));
  const record = page.locator("[data-record]");
  await expect(record.getByText("1 other package (a dependency)")).toBeVisible();
  await expect(record.getByText("1 value read from the code", { exact: false })).toBeVisible();
});

test("changing the report is announced, and the alert region waits empty", async ({ page }) => {
  await page.goto("report.html");
  await expect(page.getByRole("alert")).toBeAttached();
  await expect(page.getByRole("alert")).toBeEmpty();
  await page.getByRole("button", { name: "Archive too big to finish" }).click();
  await expect(page.getByRole("status")).toHaveText("Showing Archive too big to finish.");
  await openFile(page, "typo.json", JSON.stringify(sample("typosquat")));
  await expect(page.getByRole("status")).toHaveText("Showing typo.json.");
});

test("the file button shows a focus ring when the file input has focus", async ({ page }) => {
  await page.goto("report.html");
  await page.getByLabel("Open a report file").focus();
  await page.keyboard.press("Shift+Tab");
  await page.keyboard.press("Tab");
  const label = page.locator("label", { hasText: "Open a report file" });
  expect(await label.evaluate((el) => getComputedStyle(el).outlineStyle)).not.toBe("none");
});

test("mono text never asks for a weight that is not loaded (only 400 and 500 ship)", async ({ page }) => {
  for (const id of ["install-executed", "install-remote"]) {
    await page.goto(`report.html#${id}`);
    const heavy = await page.evaluate(() =>
      [...document.querySelectorAll("#record *")]
        .filter((el) => [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent!.trim()))
        .map((el) => getComputedStyle(el))
        .filter((cs) => cs.fontFamily.includes("IBM Plex Mono") && Number(cs.fontWeight) > 500).length,
    );
    expect(heavy).toBe(0);
  }
});

test("a mangled address still opens the viewer on the first example", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("report.html#%E0%A4%A");
  await expect(page.locator("[data-record]")).toHaveAttribute("data-record", "install-script");
  expect(errors).toEqual([]);
});
