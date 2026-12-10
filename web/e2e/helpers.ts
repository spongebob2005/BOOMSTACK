import { expect, type Page } from "@playwright/test";

// Collects console errors (CSP violations included) and uncaught exceptions for a page.
export function watchErrors(page: Page) {
  const errors: string[] = [];
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(message.text());
  });
  page.on("pageerror", (error) => errors.push(error.message));
  return errors;
}

export async function expectNoSidewaysScroll(page: Page) {
  const [width, viewport] = await page.evaluate(() => [document.documentElement.scrollWidth, window.innerWidth]);
  expect(width).toBeLessThanOrEqual(viewport);
}

export const visible = (page: Page, selector: string) =>
  page.locator(selector).first().evaluate((el) => {
    const style = getComputedStyle(el);
    return style.visibility !== "hidden" && Number(style.opacity) > 0.5;
  });
