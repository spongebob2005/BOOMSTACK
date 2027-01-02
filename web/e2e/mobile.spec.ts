import { expect, test } from "@playwright/test";
import { expectNoSidewaysScroll } from "./helpers";

// A phone: touch, coarse pointer, 390px wide.
test.use({ viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true });

// Links inside running text are exempt (WCAG 2.5.8 "inline"); everything else a thumb can hit
// gets at least 44 × 44px. The columns of a chart are as narrow as the period makes them; the table
// below the chart has the same numbers (WCAG 2.5.8 "equivalent").
async function smallTargets(page: import("@playwright/test").Page) {
  return page.evaluate(() =>
    [...document.querySelectorAll<HTMLElement>("a[href], button, [role=tab], label:has(input[type=file])")]
      .filter((el) => el.checkVisibility() && !el.closest("[role=group][aria-label*='over time']") && !el.classList.contains("sr-only") && getComputedStyle(el).display !== "inline")
      .map((el) => {
        const r = el.getBoundingClientRect();
        return { name: (el.getAttribute("aria-label") || el.textContent || "").trim().slice(0, 40), w: Math.round(r.width), h: Math.round(r.height) };
      })
      .filter((t) => t.w > 1 && (t.w < 44 || t.h < 44)),
  );
}

for (const path of ["index.html", "report.html", "dashboard-demo.html"]) {
  test(`every target on ${path} is at least 44px on a phone`, async ({ page }) => {
    await page.goto(path);
    expect(await smallTargets(page)).toEqual([]);
    await page.getByRole("button", { name: "Menu" }).click();
    expect(await smallTargets(page)).toEqual([]);
  });
}

for (const path of ["index.html", "report.html"]) {
  test(`${path} does not scroll sideways on the narrowest phone`, async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 700 });
    await page.goto(path);
    await expectNoSidewaysScroll(page);
  });
}

test("the page tells the phone its top colour", async ({ page }) => {
  await page.goto("index.html");
  await expect(page.locator('meta[name="theme-color"]')).toHaveAttribute("content", "#0c1a2b");
});

test("the page is dark before its stylesheet arrives", async ({ page }) => {
  await page.goto("index.html");
  await expect(page.locator('meta[name="color-scheme"]')).toHaveAttribute("content", "dark");
});

test("auto-translate leaves commands, signal IDs, hashes and the name alone", async ({ page }) => {
  await page.goto("index.html");
  await expect(page.locator("code").first()).toHaveAttribute("translate", "no");
  await expect(page.locator(".tag").first()).toHaveAttribute("translate", "no");
  await expect(page.getByRole("banner").getByText("BOOM STACK")).toHaveAttribute("translate", "no");
  await page.goto("report.html#express-scan");
  for (const code of await page.locator("#record code").all()) await expect(code).toHaveAttribute("translate", "no");
});
