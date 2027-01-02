import { expect, test } from "vitest";
import { AI_OUTCOMES, PACKAGE_OUTCOMES, finding } from "../dashboard/words";
import { activity, example, summarize } from "./example";

const NOW = Date.parse("2027-01-02T10:00:00Z");
const all = activity(NOW);
const scope = { days: 30, machine: "" };
const total = (list: { count: number }[]) => list.reduce((sum, c) => sum + c.count, 0);

test("the example is the same on every visit and holds nothing from the future", () => {
  expect(activity(NOW)).toEqual(all);
  for (const e of [...all.ai, ...all.packages, ...all.logs]) expect(Date.parse(e.at)).toBeLessThanOrEqual(NOW);
});

test("every number comes from the same events", async () => {
  for (const days of [7, 30, 90, 365]) {
    const { ai, packages } = summarize(all, { days, machine: "" }, NOW);
    expect(total(ai.outcomes)).toBe(ai.usage.calls);
    expect(total(ai.byDay)).toBe(ai.usage.calls);
    expect(ai.apps.reduce((n, a) => n + a.calls, 0)).toBe(ai.usage.calls);
    expect(ai.services.reduce((n, s) => n + s.calls, 0)).toBe(ai.usage.calls);
    expect(total(packages.byDay)).toBe(total(packages.outcomes));
  }
});

test("the list goes on until every event was shown once", async () => {
  const source = example(NOW);
  const ids: string[] = [];
  let before: string | null = null;
  do {
    const page: { events: { id: string }[]; next: string | null } = await source.events("ai", scope, "", before);
    ids.push(...page.events.map((e) => e.id));
    before = page.next;
  } while (before);
  expect(new Set(ids).size).toBe(ids.length);
  expect(ids).toHaveLength(summarize(all, scope, NOW).ai.usage.calls);
});

test("a machine and a result narrow the list", async () => {
  const { events } = await example(NOW).events<{ machine: string; outcome: string }>("ai", { days: 90, machine: "laptop-asha" }, "guarded", null);
  expect(events.length).toBeGreaterThan(0);
  expect(events.every((e) => e.machine === "laptop-asha" && e.outcome === "guarded")).toBe(true);
});

test("every outcome appears, and every finding has a name", () => {
  const { ai, packages } = summarize(all, { days: 365, machine: "" }, NOW);
  expect(ai.outcomes.map((o) => o.name).sort()).toEqual(AI_OUTCOMES.map((o) => o.id).sort());
  expect(packages.outcomes.map((o) => o.name).sort()).toEqual(PACKAGE_OUTCOMES.map((o) => o.id).sort());
  for (const { name } of ai.findings) expect(finding(name)).not.toBe(name);
});
