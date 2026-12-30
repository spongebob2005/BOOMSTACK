import assert from "node:assert/strict";
import { request } from "node:http";
import { before, describe, test } from "node:test";
import { answerTo, call, id, minutesAgo, scan, start } from "./helpers.ts";

type Site = Awaited<ReturnType<typeof start>>;

describe("who gets in", () => {
  let site: Site;
  let password: string;
  before(async () => {
    site = await start();
    password = await site.store.setUser("asha");
  });

  test("nothing is shown without a login", async () => {
    for (const path of ["/api/me", "/api/summary", "/api/events?lane=ai"]) assert.equal((await site.get(path)).status, 401);
    assert.equal((await site.get("/api/me", "boomstack=wrong")).status, 401);
  });

  test("a login lasts until the logout", async () => {
    const cookie = await site.login("asha", password);
    assert.deepEqual((await site.get("/api/me", cookie)).body, { user: "asha" });
    await site.post("/api/logout", {}, { Cookie: cookie });
    assert.equal((await site.get("/api/me", cookie)).status, 401);
  });

  test("a new password ends the sessions", async () => {
    const cookie = await site.login("asha", password);
    password = await site.store.setUser("asha");
    assert.equal((await site.get("/api/me", cookie)).status, 401);
  });

  test("a wrong password, an unknown user and objects are refused", async () => {
    const attempts = [
      [{ user: "asha", password: "wrong" }, 401],
      [{ user: "nobody", password }, 401],
      [{ user: { $ne: null }, password: { $ne: null } }, 400],
      [null, 400],
    ] as const;
    for (const [body, status] of attempts) {
      const response = await site.post("/api/login", body);
      assert.equal(response.status, status);
      assert.equal(response.headers.get("set-cookie"), null);
    }
  });

  test("guessing is stopped, for this user only", async () => {
    const guess = () => site.post("/api/login", { user: "victim", password: "guess" });
    const statuses = (await Promise.all(Array.from({ length: 13 }, guess))).map((response) => response.status);
    assert.equal(statuses.filter((status) => status === 401).length, 10);
    assert.equal(statuses.filter((status) => status === 429).length, 3);
    await site.login("asha", password);
  });

  test("another site cannot log in or out", async () => {
    for (const path of ["/api/login", "/api/logout"])
      assert.equal((await site.post(path, { user: "asha", password }, { Origin: "https://evil.example" })).status, 403);
    const form = await fetch(`${site.url}/api/login`, { method: "POST", body: "user=asha" });
    assert.equal(form.status, 415);
  });

  test("the cookie cannot be read by a script, and needs https where there is https", async () => {
    const plain = await site.post("/api/login", { user: "asha", password });
    assert.match(plain.headers.get("set-cookie")!, /^boomstack=[\w-]{43}; Path=\/; HttpOnly; SameSite=Strict; Max-Age=43200$/);
    const other = await start({ secure: true });
    const secret = await other.store.setUser("asha");
    const secure = await other.post("/api/login", { user: "asha", password: secret });
    assert.match(secure.headers.get("set-cookie")!, /^__Host-boomstack=.*; Secure$/);
  });
});

describe("machines", () => {
  let site: Site;
  before(async () => void (site = await start()));

  test("only a known key can send, and a new key replaces the old one", async () => {
    const old = await site.store.setMachine("laptop");
    assert.deepEqual(await site.send(old, call()), { status: 200, body: { stored: 1, refused: 0 } });
    const key = await site.store.setMachine("laptop");
    assert.equal((await site.send(old, call())).status, 401);
    assert.equal((await site.send(key, call())).status, 200);
    assert.equal((await site.send("x".repeat(43), call())).status, 401);
    await site.store.removeMachine("laptop");
    assert.equal((await site.send(key, call())).status, 401);
  });

  test("one unreadable event does not hold up the others", async () => {
    const key = await site.store.setMachine("laptop");
    assert.deepEqual((await site.send(key, call(), { kind: "ai-call" }, scan())).body, { stored: 2, refused: 1 });
  });

  test("too much at once is refused", async () => {
    const key = await site.store.setMachine("laptop");
    assert.equal((await site.send(key, ...Array.from({ length: 201 }, () => call()))).status, 400);
    assert.equal((await site.send(key, call({ prompt: "x".repeat(3_000_000) }))).status, 413);
  });
});

describe("what is shown", () => {
  let site: Site;
  let cookie: string;
  let key: string;
  before(async () => {
    site = await start();
    cookie = await site.login("asha", await site.store.setUser("asha"));
    key = await site.store.setMachine("laptop");
    const first = call({ guardrails: ["redact"], level: "suspicious", findings: { "personal.email": 3 } });
    const events = [
      answerTo(first.id, 10, 5), // before its call
      first,
      call({ app: null, findings: { "personal.email": 1, "secret.password": 1 }, action: "block", sent_to: null }),
      call({ at: minutesAgo(3 * 24 * 60) }),
      scan(),
      scan({ name: "expresz", action: "block", signals: ["typosquat.name"] }),
      { kind: "ai-log", id: id(), at: minutesAgo(1), command: "ai audit", totals: { "not approved": 4 }, exit_code: 3 },
    ];
    await site.send(key, ...events);
    await site.send(key, ...events); // sent twice, counted once
  });

  test("the summary counts each event once", async () => {
    const { body } = await site.get("/api/summary?days=7&tz=Asia/Kolkata", cookie);
    const byName = (list: { name: string; count: number }[]) => Object.fromEntries(list.map((x) => [x.name, x.count]));
    assert.deepEqual(byName(body.ai.outcomes), { clean: 1, guarded: 1, blocked: 1 });
    assert.deepEqual(body.ai.usage, { calls: 3, inputTokens: 10, outputTokens: 5, bytes: 300 });
    assert.deepEqual(byName(body.ai.findings), { "personal.email": 2, "secret.password": 1 });
    const app = body.ai.apps.find((x: { name: string | null }) => x.name === "invoice-bot");
    assert.deepEqual([app.calls, app.guarded, app.blocked, app.inputTokens], [2, 1, 0, 10]);
    assert.equal(body.ai.byDay.length, 3);
    assert.deepEqual(byName(body.packages.outcomes), { allow: 1, block: 1 });
    assert.deepEqual(byName(body.packages.signals), { "typosquat.name": 1 });
    assert.deepEqual(body.logs[0].totals, [{ name: "not approved", count: 4 }]);
    assert.equal(body.machines[0].name, "laptop");
  });

  test("the period limits what is counted", async () => {
    assert.equal((await site.get("/api/summary?days=1", cookie)).body.ai.usage.calls, 2);
    assert.equal((await site.get("/api/summary?machine=other", cookie)).body.ai.usage.calls, 0);
  });

  test("an empty period is all zeros", async () => {
    const empty = await start();
    const other = await empty.login("asha", await empty.store.setUser("asha"));
    const { body } = await empty.get("/api/summary", other);
    assert.deepEqual(body.ai.usage, { calls: 0, inputTokens: 0, outputTokens: 0, bytes: 0 });
    assert.deepEqual(body.packages, { outcomes: [], byDay: [], signals: [] });
  });

  test("events can be listed and filtered", async () => {
    const list = async (query: string) => (await site.get(`/api/events?${query}`, cookie)).body.events;
    const all = await list("lane=ai");
    assert.equal(all.length, 3);
    assert.deepEqual(all.find((e: { outcome: string }) => e.outcome === "guarded").answer.tokens, { input: 10, output: 5 });
    assert.equal((await list("lane=ai&outcome=blocked")).length, 1);
    assert.deepEqual((await list("lane=packages&outcome=block")).map((e: { name: string }) => e.name), ["expresz"]);
    assert.equal((await list("lane=ai&machine=other")).length, 0);
  });

  test("long lists come in pages, without gaps or repeats", async () => {
    const other = await site.store.setMachine("server");
    const at = minutesAgo(2); // all at the same moment
    await site.send(other, ...Array.from({ length: 120 }, () => call({ at })));
    const seen: string[] = [];
    let next: string | null = "";
    while (next !== null) {
      const { body } = await site.get(`/api/events?lane=ai&machine=server${next && `&before=${encodeURIComponent(next)}`}`, cookie);
      seen.push(...body.events.map((event: { id: string }) => event.id));
      next = body.next;
    }
    assert.deepEqual([seen.length, new Set(seen).size], [120, 120]);
  });

  test("one machine cannot change the events of another", async () => {
    const event = call({ app: "mine" });
    await site.send(key, event);
    await site.send(await site.store.setMachine("rogue"), { ...event, app: "changed" });
    const { body } = await site.get("/api/events?lane=ai&machine=laptop", cookie);
    assert.ok(body.events.some((e: { app: string }) => e.app === "mine"));
  });

  test("questions that make no sense are refused", async () => {
    for (const query of ["", "lane=x", "lane=ai&outcome=x", "lane=ai&days=8", "lane=ai&tz=Mars", "lane=ai&before=x", "lane=ai&outcome[$ne]=x&days=NaN"])
      assert.equal((await site.get(`/api/events?${query}`, cookie)).status, 400, query);
  });
});

describe("pages", () => {
  let site: Site;
  before(async () => void (site = await start()));

  test("the page and its files are served with a strict policy", async () => {
    const page = await fetch(site.url);
    assert.equal(page.status, 200);
    assert.match(page.headers.get("content-security-policy")!, /default-src 'none'.*frame-ancestors 'none'/);
    assert.equal((await fetch(`${site.url}/assets/a.js`)).headers.get("content-type"), "text/javascript; charset=utf-8");
  });

  test("nothing else is", async () => {
    // fetch would tidy these paths up before it sends them.
    const status = (path: string) =>
      new Promise((resolve, reject) => request(site.url, { path }, (r) => resolve(r.resume().statusCode)).on("error", reject).end());
    for (const path of ["/notes.txt", "/../package.json", "/assets/..%2f..%2fpackage.json", "//etc/passwd", "/api/none", "/assets"])
      assert.equal(await status(path), 404, path);
    assert.equal((await fetch(site.url, { method: "DELETE" })).status, 405);
  });

  test("a failure says nothing about itself", async () => {
    const other = await start();
    const cookie = await other.login("asha", await other.store.setUser("asha"));
    other.store.summary = () => Promise.reject(new Error("mongodb://user:password@host"));
    assert.deepEqual(await other.get("/api/summary", cookie), { status: 500, body: { error: "the server failed" } });
    assert.deepEqual(other.lines, ["error: Error for GET"]);
  });
});
