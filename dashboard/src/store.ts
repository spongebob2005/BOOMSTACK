// Everything that is asked of MongoDB.
import { MongoClient, type AnyBulkWriteOperation, type Collection, type Document, type UpdateFilter } from "mongodb";
import { hashPassword, hashToken, newToken, passwordMatches } from "./auth.ts";
import type { Answer, Received, Stored } from "./events.ts";

const SESSION_MS = 12 * 60 * 60_000;
const PAGE = 25;
const TOP = 10;

interface User {
  _id: string; // the name
  password: string;
}
interface Session {
  _id: string; // hash of the token
  user: string;
  until: Date;
}
interface Machine {
  _id: string; // the name
  key: string; // hash of it
  createdAt: Date;
  lastSeen: Date | null;
}
// The answer to a call is kept with the call. It can come first, and is then all there is.
type StoredEvent = { _id: string; machine: string; at: Date; answer?: Answer } & Partial<Stored>;

export interface Period {
  days: number;
  timeZone: string;
  machine?: string;
}
export interface Filter extends Period {
  lane: "ai" | "packages";
  outcome?: string;
  before?: { at: Date; id: string };
}

export class Store {
  readonly #client: MongoClient;
  readonly #users: Collection<User>;
  readonly #sessions: Collection<Session>;
  readonly #machines: Collection<Machine>;
  readonly #events: Collection<StoredEvent>;

  private constructor(client: MongoClient) {
    const db = client.db();
    this.#client = client;
    this.#users = db.collection("users");
    this.#sessions = db.collection("sessions");
    this.#machines = db.collection("machines");
    this.#events = db.collection("events");
  }

  static async open(url: string, keepDays = 365): Promise<Store> {
    const store = new Store(await MongoClient.connect(url, { serverSelectionTimeoutMS: 10_000 }));
    await store.#sessions.createIndex({ until: 1 }, { expireAfterSeconds: 0 });
    await store.#machines.createIndex({ key: 1 }, { unique: true });
    await store.#events.createIndex({ kind: 1, at: -1, _id: -1 });
    await store.#keepFor(keepDays * 86_400);
    return store;
  }

  /** MongoDB deletes events that are older. An index that exists keeps its time, so it is changed. */
  async #keepFor(seconds: number): Promise<void> {
    const db = this.#client.db();
    const existing = (await this.#events.indexes()).find((index) => index.name === "old-events");
    if (!existing) await this.#events.createIndex({ at: 1 }, { name: "old-events", expireAfterSeconds: seconds });
    else if (existing.expireAfterSeconds !== seconds)
      await db.command({ collMod: "events", index: { name: "old-events", expireAfterSeconds: seconds } });
  }

  close = (): Promise<void> => this.#client.close();
  drop = (): Promise<boolean> => this.#client.db().dropDatabase();
  ping = (): Promise<Document> => this.#client.db().command({ ping: 1 });

  // People

  /** Makes a user, or gives an existing one a new password and ends their sessions. */
  async setUser(name: string): Promise<string> {
    const password = newToken().slice(0, 20);
    await this.#users.updateOne({ _id: name }, { $set: { password: await hashPassword(password) } }, { upsert: true });
    await this.#sessions.deleteMany({ user: name });
    return password;
  }

  async removeUser(name: string): Promise<boolean> {
    const removed = (await this.#users.deleteOne({ _id: name })).deletedCount === 1;
    await this.#sessions.deleteMany({ user: name });
    return removed;
  }

  users = async (): Promise<string[]> => (await this.#users.find().sort({ _id: 1 }).toArray()).map((user) => user._id);

  /** The token of a new session, or null. */
  async login(name: string, password: string): Promise<string | null> {
    const user = await this.#users.findOne({ _id: name });
    if (!(await passwordMatches(password, user?.password))) return null;
    const token = newToken();
    await this.#sessions.insertOne({ _id: hashToken(token), user: name, until: new Date(Date.now() + SESSION_MS) });
    return token;
  }

  async userOf(token: string): Promise<string | null> {
    // MongoDB removes old sessions about once a minute, so the time is compared as well.
    return (await this.#sessions.findOne({ _id: hashToken(token), until: { $gt: new Date() } }))?.user ?? null;
  }

  logout = async (token: string): Promise<void> => void (await this.#sessions.deleteOne({ _id: hashToken(token) }));

  // Machines

  /** Makes a machine, or gives an existing one a new key. The old key then no longer works. */
  async setMachine(name: string): Promise<string> {
    const key = newToken();
    await this.#machines.updateOne(
      { _id: name },
      { $set: { key: hashToken(key) }, $setOnInsert: { createdAt: new Date(), lastSeen: null } },
      { upsert: true },
    );
    return key;
  }

  /** Its events stay. */
  removeMachine = async (name: string): Promise<boolean> => (await this.#machines.deleteOne({ _id: name })).deletedCount === 1;

  machines = async (): Promise<{ name: string; lastSeen: Date | null }[]> =>
    (await this.#machines.find().sort({ _id: 1 }).toArray()).map(({ _id, lastSeen }) => ({ name: _id, lastSeen }));

  machineOf = async (key: string): Promise<string | null> => (await this.#machines.findOne({ key: hashToken(key) }))?._id ?? null;

  // Events

  /** Writing the same event again changes nothing. The id of an event holds the machine, so that
      one machine cannot change the events of another. */
  async add(machine: string, received: Received[]): Promise<void> {
    const writes: AnyBulkWriteOperation<StoredEvent>[] = [];
    const write = (id: string, update: UpdateFilter<StoredEvent>) =>
      writes.push({ updateOne: { filter: { _id: `${machine}:${id}` }, update, upsert: true } });
    for (const item of received) {
      if ("ignored" in item) continue;
      if ("answer" in item) write(item.answerTo, { $set: { answer: item.answer }, $setOnInsert: { machine, at: item.at } });
      else write(item.id, { $set: { machine, ...item.event } });
    }
    if (writes.length) await this.#events.bulkWrite(writes, { ordered: false });
    await this.#machines.updateOne({ _id: machine }, { $set: { lastSeen: new Date() } });
  }

  async list({ lane, days, outcome, machine, before }: Filter): Promise<{ events: Document[]; next: string | null }> {
    const found = await this.#events
      .find({
        kind: lane === "ai" ? "ai-call" : "package",
        at: { $gte: since(days) },
        ...(outcome && { outcome }),
        ...(machine && { machine }),
        ...(before && { $or: [{ at: { $lt: before.at } }, { at: before.at, _id: { $lt: before.id } }] }),
      } as Document)
      .sort({ at: -1, _id: -1 })
      .limit(PAGE + 1)
      .toArray();
    const events = found.slice(0, PAGE).map(({ _id, ...event }) => ({ id: _id, ...event }));
    const last = events.at(-1);
    return { events, next: found.length > PAGE && last ? `${last.at.getTime()}~${last.id}` : null };
  }

  async summary({ days, timeZone, machine }: Period): Promise<Document> {
    const shown = { at: { $gte: since(days) }, ...(machine && { machine }) };
    const day = { $dateToString: { date: "$at", format: "%Y-%m-%d", timezone: timeZone } };
    const sumIf = (outcome: string) => ({ $sum: { $cond: [{ $eq: ["$outcome", outcome] }, 1, 0] } });
    const byDay = [
      { $group: { _id: { day, outcome: "$outcome" }, count: { $sum: 1 } } },
      { $project: { _id: 0, day: "$_id.day", outcome: "$_id.outcome", count: 1 } },
      { $sort: { day: 1 } },
    ];
    const outcomes = [{ $group: { _id: "$outcome", count: { $sum: 1 } } }, { $project: { _id: 0, name: "$_id", count: 1 } }];
    const usage = {
      calls: { $sum: 1 },
      inputTokens: { $sum: "$answer.tokens.input" },
      outputTokens: { $sum: "$answer.tokens.output" },
      bytes: { $sum: "$bytes" },
    };
    const by = (field: string) => [
      {
        $group: {
          _id: field,
          ...usage,
          guarded: sumIf("guarded"),
          rerouted: sumIf("rerouted"),
          blocked: sumIf("blocked"),
          unguarded: sumIf("unguarded"),
        },
      },
      { $sort: { calls: -1, _id: 1 } },
      { $limit: TOP },
      { $project: { _id: 0, name: "$_id", calls: 1, inputTokens: 1, outputTokens: 1, bytes: 1, guarded: 1, rerouted: 1, blocked: 1, unguarded: 1 } },
    ];
    // In how many calls or packages something was found, not how often.
    const top = (list: string, name: string) => [
      { $unwind: list },
      { $group: { _id: name, count: { $sum: 1 } } },
      { $sort: { count: -1, _id: 1 } },
      { $limit: TOP },
      { $project: { _id: 0, name: "$_id", count: 1 } },
    ];
    const facet = async (kind: string, facets: Document): Promise<Document> =>
      (await this.#events.aggregate([{ $match: { kind, ...shown } }, { $facet: facets }]).toArray())[0]!;

    const [ai, packages, logs, machines] = await Promise.all([
      facet("ai-call", {
        outcomes,
        byDay,
        usage: [{ $group: { _id: null, ...usage } }, { $project: { _id: 0 } }],
        apps: by("$app"),
        services: by("$service"),
        findings: top("$findings", "$findings.name"),
      }),
      facet("package", { outcomes, byDay, signals: top("$signals", "$signals") }),
      this.#events.find({ kind: "ai-log", ...shown } as Document).sort({ at: -1 }).limit(5).toArray(),
      this.machines(),
    ]);
    return {
      ai: { ...ai, usage: ai.usage[0] ?? { calls: 0, inputTokens: 0, outputTokens: 0, bytes: 0 } },
      packages,
      logs: logs.map((log) => ({ machine: log.machine, at: log.at, totals: (log as Document).totals })),
      machines,
    };
  }
}

const since = (days: number): Date => new Date(Date.now() - days * 86_400_000);
