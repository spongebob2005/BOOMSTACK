import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after } from "node:test";
import { dashboard } from "../src/server.ts";
import { Store } from "../src/store.ts";

const MONGO = process.env.TEST_MONGODB_URL ?? "mongodb://127.0.0.1:27017";

const open: (() => Promise<void>)[] = [];
after(async () => void (await Promise.all(open.map((close) => close()))));

/** A server with a database of its own, which is deleted after the tests of the file. */
export async function start(options: { secure?: boolean } = {}) {
  const store = await Store.open(`${MONGO}/boomstack-test-${crypto.randomUUID()}`);
  const pages = mkdtempSync(join(tmpdir(), "boomstack-pages-"));
  mkdirSync(join(pages, "assets"));
  writeFileSync(join(pages, "dashboard.html"), "<!doctype html><title>page</title>");
  writeFileSync(join(pages, "assets", "a.js"), "1");
  writeFileSync(join(pages, "notes.txt"), "not for the web");
  const lines: string[] = [];
  const server = dashboard({ store, pages, secure: options.secure ?? false, log: (line) => lines.push(line) });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  open.push(async () => {
    server.closeAllConnections();
    server.close();
    await store.drop();
    await store.close();
    rmSync(pages, { recursive: true });
  });

  const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
    fetch(url + path, { method: "POST", headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(body) });
  const send = async (key: string, ...events: unknown[]) => {
    const response = await post("/api/events", { events }, { Authorization: `Bearer ${key}` });
    return { status: response.status, body: (await response.json()) as { stored: number; refused: number } };
  };
  const login = async (user: string, password: string) => (await post("/api/login", { user, password })).headers.get("set-cookie")!.split(";")[0]!;
  const get = async (path: string, cookie = "") => {
    const response = await fetch(url + path, { headers: { Cookie: cookie } });
    return { status: response.status, body: (await response.json()) as any };
  };
  return { url, store, lines, post, send, login, get };
}

let last = 0;
export const id = (n = ++last): string => n.toString(16).padStart(32, "0");
export const minutesAgo = (minutes: number): string => new Date(Date.now() - minutes * 60_000).toISOString();

export const call = (fields: Record<string, unknown> = {}) => ({
  kind: "ai-call",
  id: id(),
  at: minutesAgo(1),
  command: "ai call",
  service: "openai",
  app: "invoice-bot",
  bytes: 100,
  level: "trusted",
  action: "forward",
  sent_to: "openai",
  enforcement: "block",
  would: null,
  reason: "nothing sensitive was found",
  findings: {},
  guardrails: [],
  replaced: 0,
  ...fields,
});
export const answerTo = (callId: string, input: number, output: number) => ({
  kind: "ai-answer",
  id: id(),
  at: minutesAgo(1),
  command: "ai answer",
  call: callId,
  http_status: 200,
  outcome: "ok",
  removed: {},
  tokens: { input, output },
});
export const scan = (fields: Record<string, unknown> = {}) => ({
  kind: "package",
  id: id(),
  at: minutesAgo(1),
  command: "scan",
  package_manager: "npm",
  ecosystem: "npm",
  name: "express",
  version: "5.2.1",
  action: "allow",
  score: 0.1,
  band: "low",
  complete: true,
  signals: [],
  dependencies: null,
  stopped_by: [],
  installed: false,
  error: null,
  exit_code: 0,
  ...fields,
});
