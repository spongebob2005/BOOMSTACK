import { expect, test, type Page } from "@playwright/test";
import { expectNoSidewaysScroll, visible, watchErrors } from "./helpers";

const SAMPLE_IDS = ["install-script", "typosquat", "archive-bomb", "path-traversal", "allowed-scan", "install-dry-run", "install-executed"];

// Scrolls to a point in the pinned walkthrough (0 = its start, 1 = its end) and lets the scrub settle.
async function scrollWalk(page: Page, progress: number) {
  await page.evaluate(async (p) => {
    const section = document.getElementById("walk")!;
    const spacer = section.parentElement?.classList.contains("pin-spacer") ? section.parentElement : section;
    const top = spacer.getBoundingClientRect().top + window.scrollY;
    const length = spacer.offsetHeight - window.innerHeight;
    window.scrollTo({ top: top + Math.max(0, length) * p, behavior: "instant" });
  }, progress);
  await page.waitForTimeout(1500);
}

test.describe("home on a wide screen", () => {
  test("loads cleanly, with no errors and no sideways scrolling", async ({ page }) => {
    const errors = watchErrors(page);
    await page.goto("index.html");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Check an npm package before you install it.");
    await expectNoSidewaysScroll(page);
    expect(errors).toEqual([]);
  });

  test("the walkthrough stops the malicious package at the gate and stamps Block", async ({ page }) => {
    await page.goto("index.html");
    await scrollWalk(page, 0.995);
    const walk = page.locator("#walk");
    expect(await visible(page, "#walk [data-stamp]")).toBe(true);
    await expect(walk.locator("[data-stamp]")).toHaveText("Block");
    await expect(walk.locator("[data-readout]")).toHaveText("Verdict");
    await expect(walk.getByText("Decided by the rule").first()).toBeVisible();
  });

  test("the express tab lets the package through to Install gate and stamps Allow", async ({ page }) => {
    await page.goto("index.html");
    await scrollWalk(page, 0.02);
    await page.getByRole("tab", { name: "express 5.2.1, installed" }).click();
    await scrollWalk(page, 0.995);
    expect(await visible(page, "#walk [data-stamp]")).toBe(true);
    await expect(page.locator("#walk [data-stamp]")).toHaveText("Allow");
    const installLamp = page.locator('#walk [data-post]:has-text("Install gate") [data-lamp]');
    expect(await installLamp.evaluate((el) => Number(getComputedStyle(el).opacity))).toBeGreaterThan(0.5);
  });

  test("switching runs mid-scroll keeps the belt where the scroll is", async ({ page }) => {
    await page.goto("index.html");
    await scrollWalk(page, 0.45);
    await expect(page.locator("#walk [data-readout]")).toHaveText(/^Station \d+ of \d+$/);
    await page.getByRole("tab", { name: "express 5.2.1, installed" }).click();
    await page.waitForTimeout(1200);
    // No scrolling since the switch: the new run must already sit mid-way, not at its verdict.
    await expect(page.locator("#walk [data-readout]")).toHaveText(/^Station \d+ of \d+$/);
    expect(await visible(page, "#walk [data-stamp]")).toBe(false);
    const installLamp = page.locator('#walk [data-post]:has-text("Install gate") [data-lamp]');
    expect(await installLamp.evaluate((el) => Number(getComputedStyle(el).opacity))).toBeLessThan(0.5);
  });

  test("scrolling back to the start resets the walkthrough", async ({ page }) => {
    await page.goto("index.html");
    await scrollWalk(page, 0.995);
    await scrollWalk(page, 0);
    await expect(page.locator("#walk [data-readout]")).toHaveText("At the entrance");
    const lit = await page.locator('#walk [data-lamp="travel"]').evaluateAll((els) =>
      els.filter((el) => getComputedStyle(el).visibility !== "hidden" && Number(getComputedStyle(el).opacity) > 0.1).length,
    );
    expect(lit).toBe(0);
  });

  test("every outcome row opens its report in the viewer", async ({ page }) => {
    await page.goto("index.html");
    const hrefs = await page.locator("#outcomes a[href^='report.html#']").evaluateAll((links) => links.map((a) => a.getAttribute("href")));
    expect(hrefs).toEqual(SAMPLE_IDS.map((id) => `report.html#${id}`));
  });
});

test.describe("home with reduced motion", () => {
  test.use({ reducedMotion: "reduce" });
  test("shows the stations as a list, pins nothing and shows the stamp", async ({ page }) => {
    await page.goto("index.html");
    await expect(page.locator("#walk ol[aria-label='Inspection stages']")).toBeVisible();
    await expect(page.locator(".pin-spacer")).toHaveCount(0);
    await expect(page.locator("#walk .stamp").last()).toBeVisible();
  });
});

test.describe("home on a phone", () => {
  test.use({ viewport: { width: 390, height: 844 } });
  test("runs the same belt as a wide screen, stamps Block and never scrolls sideways", async ({ page }) => {
    const errors = watchErrors(page);
    await page.goto("index.html");
    await expect(page.locator(".pin-spacer")).toHaveCount(1);
    await scrollWalk(page, 0.995);
    expect(await visible(page, "#walk [data-stamp]")).toBe(true);
    await expect(page.locator("#walk [data-stamp]")).toHaveText("Block");
    await expect(page.locator("#walk [data-readout]")).toHaveText("Verdict");
    // The pinned section fits the phone's screen: the tabs and the readout are not cut off or covered.
    const tab = page.getByRole("tab", { name: "express 5.2.1, installed" });
    const command = page.locator("#walk p.font-mono").first();
    expect((await tab.boundingBox())!.y + (await tab.boundingBox())!.height).toBeLessThanOrEqual((await command.boundingBox())!.y);
    const readout = await page.locator("#walk [data-readout]").boundingBox();
    expect(readout!.y + readout!.height).toBeLessThanOrEqual(844);
    await expectNoSidewaysScroll(page);
    expect(errors).toEqual([]);
  });
});

test("every section of both pages is inside the main landmark", async ({ page }) => {
  await page.goto("index.html");
  for (const id of ["walk", "how", "decides", "gate", "outcomes", "exit-codes", "limits"]) await expect(page.locator(`main #${id}`)).toHaveCount(1);
  await page.goto("report.html");
  await expect(page.locator("main [data-record]")).toHaveCount(1);
});
