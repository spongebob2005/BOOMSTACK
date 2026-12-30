import assert from "node:assert/strict";
import { test } from "node:test";
import { receive } from "../src/events.ts";
import { answerTo, call, id, scan } from "./helpers.ts";

const event = (value: unknown) => {
  const received = receive(value);
  assert.ok(received && "event" in received);
  return received.event;
};

test("the outcome of a call says what happened to the data", () => {
  const cases = [
    [{}, "clean"],
    [{ guardrails: ["redact"] }, "guarded"],
    [{ action: "reroute", guardrails: ["redact"] }, "rerouted"],
    [{ action: "block" }, "blocked"],
    [{ would: { action: "block" }, enforcement: "log" }, "unguarded"],
  ] as const;
  for (const [fields, outcome] of cases) assert.equal((event(call(fields)) as { outcome: string }).outcome, outcome);
});

test("a run that stopped with an error is a failed package check", () => {
  const failed = event(scan({ error: "SpecError", action: null, name: null }));
  assert.ok(failed.kind === "package");
  assert.equal(failed.outcome, "failed");
});

test("only known fields of the right type are kept", () => {
  const odd = event(
    call({ prompt: "Write to asha", app: { $gt: "" }, bytes: -5, reason: "x".repeat(1000), findings: { "secret.password": 2, bad: "3" } }),
  );
  assert.ok(odd.kind === "ai-call");
  assert.equal("prompt" in odd, false);
  assert.deepEqual([odd.app, odd.bytes, odd.reason?.length], [null, null, 300]);
  assert.deepEqual(odd.findings, [{ name: "secret.password", count: 2 }]);
});

test("characters that hide or reorder text are replaced", () => {
  const odd = event(scan({ name: "exp\u202Eress\u0000" }));
  assert.ok(odd.kind === "package");
  assert.equal(odd.name, "exp\uFFFDress\uFFFD");
});

test("what cannot be read is refused", () => {
  const tomorrow = new Date(Date.now() + 2 * 86_400_000).toISOString();
  for (const value of [
    null,
    [],
    "text",
    {},
    call({ id: "1" }),
    call({ id: { $ne: null } }),
    call({ at: "yesterday" }),
    call({ at: tomorrow }),
    call({ action: "maybe" }),
    call({ kind: "other" }),
    scan({ action: "maybe" }),
    { ...answerTo(id(), 1, 1), call: "x" },
  ])
    assert.equal(receive(value), null);
});

test("a check that sent nothing is not a call", () => {
  assert.ok("ignored" in receive(call({ command: "ai check" }))!);
});
