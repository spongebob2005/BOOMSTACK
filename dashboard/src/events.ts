// Reads what `boomstack dashboard send` sends. A machine has a key but is not trusted further: only
// the fields below are kept, each with a type and a limit, so nothing else gets into the database.

export type AiOutcome = "clean" | "guarded" | "rerouted" | "blocked" | "unguarded";
export type PackageOutcome = "allow" | "warn" | "block" | "failed";

export interface Count {
  name: string;
  count: number;
}
export interface Answer {
  outcome: string | null;
  httpStatus: number | null;
  removed: Count[];
  tokens: { input: number; output: number } | null;
}
export interface AiCall {
  kind: "ai-call";
  at: Date;
  outcome: AiOutcome;
  service: string | null;
  app: string | null;
  level: string | null;
  reason: string | null;
  sentTo: string | null;
  enforcement: string | null;
  bytes: number | null;
  findings: Count[];
  guardrails: string[];
}
export interface PackageCheck {
  kind: "package";
  at: Date;
  outcome: PackageOutcome;
  command: string;
  manager: string | null;
  name: string | null;
  version: string | null;
  score: number | null;
  band: string | null;
  complete: boolean | null;
  signals: string[];
  dependencies: number | null;
  stoppedBy: { name: string; version: string; action: string }[];
  installed: boolean;
  error: string | null;
}
export interface LogCheck {
  kind: "ai-log";
  at: Date;
  totals: Count[];
}
export type Stored = AiCall | PackageCheck | LogCheck;

export type Received =
  | { id: string; event: Stored }
  | { id: string; at: Date; answerTo: string; answer: Answer }
  | { id: string; ignored: true }; // understood, but nothing that a dashboard shows

type Fields = Record<string, unknown>;

const TEXT = 300;
const ITEMS = 50;
const DAY_MS = 86_400_000;

const isObject = (value: unknown): value is Fields => typeof value === "object" && value !== null && !Array.isArray(value);

// Control characters and those that turn the direction of text could make one name look like another.
const text = (value: unknown, limit = TEXT): string | null =>
  typeof value === "string" ? value.replace(/[\p{Cc}\p{Cf}\p{Cs}]/gu, "\uFFFD").slice(0, limit) : null;
const number = (value: unknown, most: number): number | null =>
  typeof value === "number" && value >= 0 && value <= most ? value : null;
const whole = (value: unknown, most = 1e12): number | null => (Number.isInteger(value) ? number(value, most) : null);
const texts = (value: unknown): string[] =>
  Array.isArray(value) ? value.slice(0, ITEMS).flatMap((item) => text(item, 100) ?? []) : [];
// Names such as "secret.password" hold a dot, which has a meaning in the name of a MongoDB field.
const counts = (value: unknown): Count[] =>
  isObject(value)
    ? Object.entries(value)
        .slice(0, ITEMS)
        .flatMap(([name, n]) => ((n = whole(n)) ? [{ name: text(name, 100)!, count: n as number }] : []))
    : [];

function aiOutcome(event: Fields): AiOutcome | null {
  if (event.action === "block") return "blocked";
  if (event.action === "reroute") return "rerouted";
  if (event.action !== "forward") return null;
  if (isObject(event.would)) return "unguarded"; // the policy is not enforced yet
  return texts(event.guardrails).length ? "guarded" : "clean";
}

function packageOutcome(event: Fields): PackageOutcome | null {
  if (event.error != null) return "failed";
  return event.action === "allow" || event.action === "warn" || event.action === "block" ? event.action : null;
}

function answer(event: Fields): Answer {
  const tokens = isObject(event.tokens) ? event.tokens : null;
  return {
    outcome: text(event.outcome, 20),
    httpStatus: whole(event.http_status, 999),
    removed: counts(event.removed),
    tokens: tokens && { input: whole(tokens.input, 1e9) ?? 0, output: whole(tokens.output, 1e9) ?? 0 },
  };
}

/** The event, or null if it cannot be read. */
export function receive(value: unknown, now = Date.now()): Received | null {
  if (!isObject(value) || typeof value.id !== "string" || !/^[0-9a-f]{32}$/.test(value.id)) return null;
  const at = new Date(typeof value.at === "string" ? value.at : NaN);
  // A clock can be wrong, but an event from next year would stay on top of every list.
  if (Number.isNaN(at.getTime()) || at.getTime() > now + DAY_MS) return null;
  const id = value.id;

  switch (value.kind) {
    case "ai-answer":
      if (typeof value.call !== "string" || !/^[0-9a-f]{32}$/.test(value.call)) return null;
      return { id, at, answerTo: value.call, answer: answer(value) };
    case "ai-log":
      return { id, event: { kind: "ai-log", at, totals: counts(value.totals) } };
    case "ai-call": {
      if (value.command !== "ai call") return { id, ignored: true }; // `ai check` sends nothing to an AI
      const outcome = aiOutcome(value);
      if (!outcome) return null;
      return {
        id,
        event: {
          kind: "ai-call",
          at,
          outcome,
          service: text(value.service, 100),
          app: text(value.app, 60),
          level: text(value.level, 20),
          reason: text(value.reason),
          sentTo: text(value.sent_to, 100),
          enforcement: text(value.enforcement, 20),
          bytes: whole(value.bytes),
          findings: counts(value.findings),
          guardrails: texts(value.guardrails),
        },
      };
    }
    case "package": {
      const outcome = packageOutcome(value);
      if (!outcome) return null;
      return {
        id,
        event: {
          kind: "package",
          at,
          outcome,
          command: text(value.command, 20) ?? "",
          manager: text(value.package_manager, 20),
          name: text(value.name),
          version: text(value.version, 100),
          score: number(value.score, 1),
          band: text(value.band, 20),
          complete: typeof value.complete === "boolean" ? value.complete : null,
          signals: texts(value.signals),
          dependencies: whole(value.dependencies, 1e6),
          stoppedBy: (Array.isArray(value.stopped_by) ? value.stopped_by : [])
            .filter(isObject)
            .slice(0, ITEMS)
            .map((d) => ({ name: text(d.name) ?? "", version: text(d.version, 100) ?? "", action: text(d.action, 20) ?? "" })),
          installed: value.installed === true,
          error: text(value.error, 100),
        },
      };
    }
    default:
      return null;
  }
}
