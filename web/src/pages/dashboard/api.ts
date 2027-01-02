// What the server in dashboard/ answers. See dashboard/src/store.ts.
export interface Count {
  name: string;
  count: number;
}
export interface DayCount {
  day: string; // 2026-12-30
  outcome: string;
  count: number;
}
export interface Usage {
  calls: number;
  inputTokens: number;
  outputTokens: number;
  bytes: number;
}
export interface UsageBy extends Usage {
  name: string | null;
  guarded: number;
  rerouted: number;
  blocked: number;
  unguarded: number;
}
export interface Machine {
  name: string;
  lastSeen: string | null;
}
export interface Summary {
  ai: { outcomes: Count[]; byDay: DayCount[]; usage: Usage; apps: UsageBy[]; services: UsageBy[]; findings: Count[] };
  packages: { outcomes: Count[]; byDay: DayCount[]; signals: Count[] };
  logs: { machine: string; at: string; totals: Count[] }[];
  machines: Machine[];
}
export interface AiEvent {
  id: string;
  machine: string;
  at: string;
  outcome: string;
  service: string | null;
  app: string | null;
  reason: string | null;
  sentTo: string | null;
  findings: Count[];
  answer?: { tokens: { input: number; output: number } | null };
}
export interface PackageEvent {
  id: string;
  machine: string;
  at: string;
  outcome: string;
  command: string;
  manager: string | null;
  name: string | null;
  version: string | null;
  score: number | null;
  signals: string[];
  dependencies: number | null;
  stoppedBy: { name: string; version: string; action: string }[];
  installed: boolean;
  error: string | null;
}
export interface Page<T> {
  events: T[];
  next: string | null;
}

/** The server's own words about what went wrong; status 0 if it did not answer. */
export class ApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function ask<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, init);
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    throw new ApiError(0, "The dashboard server does not answer.");
  }
  const body = await response.json().catch(() => null);
  if (!response.ok) throw new ApiError(response.status, body?.error ?? `The server failed (HTTP ${response.status}).`);
  return body as T;
}

const post = <T>(path: string, body: unknown) =>
  ask<T>(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

export interface Scope {
  days: number;
  machine: string; // "" for all
}
export const TIME_ZONE = Intl.DateTimeFormat().resolvedOptions().timeZone;
const query = ({ days, machine }: Scope, more: Record<string, string> = {}) =>
  new URLSearchParams({ days: String(days), tz: TIME_ZONE, ...(machine && { machine }), ...more });

/** Where a dashboard gets its data: from its server, or on the website from made-up examples. */
export interface Source {
  summary: (scope: Scope, signal: AbortSignal) => Promise<Summary>;
  events: <T>(lane: "ai" | "packages", scope: Scope, outcome: string, before: string | null, signal?: AbortSignal) => Promise<Page<T>>;
}

export const me = (signal: AbortSignal) => ask<{ user: string }>("/api/me", { signal });
export const login = (user: string, password: string) => post<{ user: string }>("/api/login", { user, password });
export const logout = () => post("/api/logout", {});
export const server: Source = {
  summary: (scope, signal) => ask(`/api/summary?${query(scope)}`, { signal }),
  events: (lane, scope, outcome, before, signal) =>
    ask(`/api/events?${query(scope, { lane, ...(outcome && { outcome }), ...(before && { before }) })}`, { signal }),
};
