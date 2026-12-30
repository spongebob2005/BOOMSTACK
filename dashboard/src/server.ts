// The web server: machines send events with a key, people read them after a login.
import { createReadStream, readdirSync, statSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { extname, join, sep } from "node:path";
import { Attempts } from "./auth.ts";
import { receive } from "./events.ts";
import type { Period, Store } from "./store.ts";

const MB = 1024 * 1024;
const MOST_EVENTS = 200;
const DAYS = [1, 7, 30, 90, 365];
const OUTCOMES = ["clean", "guarded", "rerouted", "blocked", "unguarded", "allow", "warn", "block", "failed"];
const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
};
const HEADERS = {
  "Content-Security-Policy":
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; " +
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Cross-Origin-Resource-Policy": "same-origin",
};

export interface Options {
  store: Store;
  pages: string; // folder with the built dashboard
  secure: boolean; // people reach it over https, so the cookie must never go over http
  log?: (line: string) => void;
}

class Refused extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export function dashboard({ store, pages, secure, log = () => {} }: Options): Server {
  const cookie = secure ? "__Host-boomstack" : "boomstack";
  const attempts = new Attempts();
  // The files are listed once, so no path of a request ever reaches the file system.
  const files = new Map(
    readdirSync(pages, { recursive: true, encoding: "utf8" })
      .filter((name) => TYPES[extname(name)] && statSync(join(pages, name)).isFile())
      .map((name) => [`/${name.split(sep).join("/")}`, join(pages, name)]),
  );

  const session = (request: IncomingMessage): string =>
    (request.headers.cookie ?? "")
      .split(";")
      .map((part) => part.trim())
      .find((part) => part.startsWith(`${cookie}=`))
      ?.slice(cookie.length + 1) ?? "";
  const setCookie = (response: ServerResponse, token: string, seconds: number) =>
    response.setHeader("Set-Cookie", `${cookie}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${seconds}${secure ? "; Secure" : ""}`);

  async function person(request: IncomingMessage): Promise<string> {
    const token = session(request);
    const user = token ? await store.userOf(token) : null;
    if (!user) throw new Refused(401, "log in first");
    return user;
  }

  // Browsers send this header by themselves. Without it the request is not from a page.
  function fromThisPage(request: IncomingMessage): void {
    const origin = request.headers.origin;
    if (origin !== undefined && URL.parse(origin)?.host !== request.headers.host) throw new Refused(403, "this comes from another site");
  }

  const routes: Record<string, (request: IncomingMessage, response: ServerResponse, query: URLSearchParams) => Promise<unknown>> = {
    "POST /api/events": async (request) => {
      const key = /^Bearer ([A-Za-z0-9_-]{20,200})$/.exec(request.headers.authorization ?? "")?.[1];
      const machine = key ? await store.machineOf(key) : null;
      if (!machine) throw new Refused(401, "unknown key");
      const body = await readJson(request, 2 * MB);
      const events = (body as { events?: unknown } | null)?.events;
      if (!Array.isArray(events) || events.length > MOST_EVENTS) throw new Refused(400, `send up to ${MOST_EVENTS} events`);
      const readable = events.map((event) => receive(event)).filter((event) => event !== null);
      await store.add(machine, readable);
      return { stored: readable.length, refused: events.length - readable.length };
    },
    "POST /api/login": async (request, response) => {
      fromThisPage(request);
      const { user, password } = ((await readJson(request, 4096)) ?? {}) as Record<string, unknown>;
      if (typeof user !== "string" || typeof password !== "string" || user.length > 100) throw new Refused(400, "give a user and a password");
      const from = `${request.socket.remoteAddress} ${user}`;
      if (attempts.tooMany(from)) throw new Refused(429, "too many failed logins; try again in 15 minutes");
      attempts.add(from);
      const token = await store.login(user, password);
      if (!token) throw new Refused(401, "wrong user or password");
      attempts.clear(from);
      setCookie(response, token, 12 * 3600);
      return { user };
    },
    "POST /api/logout": async (request, response) => {
      fromThisPage(request);
      await store.logout(session(request));
      setCookie(response, "", 0);
      return {};
    },
    "GET /api/me": async (request) => ({ user: await person(request) }),
    "GET /api/summary": async (request, _response, query) => {
      await person(request);
      return store.summary(period(query));
    },
    "GET /api/events": async (request, _response, query) => {
      await person(request);
      const lane = query.get("lane");
      if (lane !== "ai" && lane !== "packages") throw new Refused(400, "lane is ai or packages");
      const outcome = query.get("outcome") ?? undefined;
      if (outcome !== undefined && !OUTCOMES.includes(outcome)) throw new Refused(400, "unknown outcome");
      return store.list({ ...period(query), lane, outcome, before: place(query.get("before")) });
    },
    "GET /api/health": async () => {
      await store.ping();
      return { ok: true };
    },
  };

  async function handle(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const url = URL.parse(request.url ?? "", "http://dashboard");
    if (!url) throw new Refused(400, "unreadable address");
    const route = routes[`${request.method} ${url.pathname}`];
    if (route) return json(response, 200, await route(request, response, url.searchParams));
    if (url.pathname.startsWith("/api/")) throw new Refused(404, "no such address");
    if (request.method !== "GET" && request.method !== "HEAD") throw new Refused(405, "only GET");
    const name = url.pathname === "/" ? "/dashboard.html" : url.pathname;
    const file = files.get(name);
    if (!file) throw new Refused(404, "no such page");
    // Built files have a hash in their name; the page itself does not.
    const cache = name.startsWith("/assets/") ? "public, max-age=31536000, immutable" : "no-cache";
    response.writeHead(200, { "Content-Type": TYPES[extname(name)], "Cache-Control": cache });
    if (request.method === "HEAD") return void response.end();
    createReadStream(file).on("error", () => response.destroy()).pipe(response);
  }

  return createServer({ requestTimeout: 30_000 }, (request, response) => {
    for (const [name, value] of Object.entries(HEADERS)) response.setHeader(name, value);
    handle(request, response).catch((error: unknown) => {
      if (response.headersSent) return response.destroy();
      if (!(error instanceof Refused)) log(`error: ${error instanceof Error ? error.name : "unknown"} for ${request.method}`);
      if (!request.complete) response.setHeader("Connection", "close"); // the rest was not read
      const { status, message } = error instanceof Refused ? error : new Refused(500, "the server failed");
      json(response, status, { error: message });
    });
  });
}

function json(response: ServerResponse, status: number, document: unknown): void {
  response.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  response.end(JSON.stringify(document));
}

async function readJson(request: IncomingMessage, most: number): Promise<unknown> {
  // A page of another site cannot send this type without asking first, which is never allowed.
  if (!/^application\/json\b/i.test(request.headers["content-type"] ?? "")) throw new Refused(415, "send JSON");
  const parts: Buffer[] = [];
  let size = 0;
  for await (const part of request as AsyncIterable<Buffer>) {
    size += part.length;
    if (size > most) throw new Refused(413, "too large");
    parts.push(part);
  }
  try {
    return JSON.parse(Buffer.concat(parts).toString("utf8"));
  } catch {
    throw new Refused(400, "unreadable JSON");
  }
}

function period(query: URLSearchParams): Period {
  const days = Number(query.get("days") ?? 7);
  if (!DAYS.includes(days)) throw new Refused(400, `days is one of ${DAYS.join(", ")}`);
  const timeZone = query.get("tz") ?? "UTC";
  try {
    new Intl.DateTimeFormat("en", { timeZone });
  } catch {
    throw new Refused(400, "unknown time zone");
  }
  return { days, timeZone, machine: query.get("machine") || undefined };
}

function place(text: string | null): { at: Date; id: string } | undefined {
  if (text === null) return undefined;
  const [, time, id] = /^(\d{1,15})~(.{1,200})$/.exec(text) ?? [];
  if (!time || !id) throw new Refused(400, "unreadable place");
  return { at: new Date(Number(time)), id };
}
