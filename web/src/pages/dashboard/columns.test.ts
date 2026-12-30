import { expect, test } from "vitest";
import { columnLabel, columns, dayOf, ticks } from "./columns";
import { ago, share } from "./words";

const day = (d: string, count = 1, outcome = "clean") => ({ day: d, outcome, count });

test("every day has a column, also one without calls", () => {
  const made = columns([day("2026-12-30", 2), day("2026-12-30", 3, "blocked"), day("2026-12-25")], 7, "2026-12-30");
  expect(made.map((c) => c.total)).toEqual([0, 1, 0, 0, 0, 0, 5]);
  expect(made[6].counts).toEqual({ clean: 2, blocked: 3 });
  expect(columnLabel(made[6])).toBe("30 Dec");
});

test("a long period has weeks, across the end of a year", () => {
  const made = columns([day("2027-01-03"), day("2026-12-28"), day("2026-12-27")], 90, "2027-01-03");
  expect(made).toHaveLength(13);
  expect(made.slice(-2).map((c) => c.total)).toEqual([1, 2]);
  expect(columnLabel(made[12])).toBe("28 Dec to 3 Jan");
});

test("nothing at the edge of the period is lost", () => {
  const made = columns([day("2026-12-23"), day("2026-12-31")], 7, "2026-12-30");
  expect(made.reduce((sum, c) => sum + c.total, 0)).toBe(2);
});

test("the day depends on the time zone", () => {
  const late = new Date("2026-12-30T20:00:00Z");
  expect(dayOf(late, "UTC")).toBe("2026-12-30");
  expect(dayOf(late, "Asia/Kolkata")).toBe("2026-12-31");
});

test("the scale ends at a clean number that is not too small", () => {
  expect([0, 1, 2, 3, 7, 10, 11, 45, 130, 9999].map((n) => ticks(n).at(-1))).toEqual([1, 1, 2, 4, 8, 10, 20, 50, 200, 10_000]);
  for (let n = 0; n < 3000; n += 7) expect(ticks(n).every(Number.isInteger)).toBe(true);
});

test("a small share is not shown as none, nor a large one as all", () => {
  expect([share(0, 5), share(1, 1000), share(999, 1000), share(5, 5), share(0, 0)]).toEqual(["0%", "<1%", ">99%", "100%", "0%"]);
});

test("ago", () => {
  const now = Date.parse("2026-12-30T12:00:00Z");
  expect(ago("2026-12-30T12:00:20Z", now)).toBe("just now");
  expect(ago("2026-12-30T11:55:00Z", now)).toBe("5 minutes ago");
  expect(ago("2026-12-29T12:00:00Z", now)).toBe("yesterday");
});
