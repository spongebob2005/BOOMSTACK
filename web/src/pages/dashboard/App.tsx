import { useCallback, useEffect, useState, type SubmitEvent } from "react";
import { Mark } from "@/components/checkpoint/Mark";
import * as api from "./api";
import { columns, dayOf } from "./columns";
import { Events } from "./Events";
import { Card, Chart, Empty, Outcomes, Ranked } from "./parts";
import { AI_OUTCOMES, PACKAGE_OUTCOMES, ago, compact, finding, full } from "./words";

const REFRESH_MS = 10_000;
const PERIODS = [
  { days: 7, label: "Last 7 days" },
  { days: 30, label: "Last 30 days" },
  { days: 90, label: "Last 90 days" },
  { days: 365, label: "Last year" },
];
const LANES = [
  { id: "ai", label: "AI calls" },
  { id: "packages", label: "Packages" },
] as const;
type Lane = (typeof LANES)[number]["id"];

const FIELD = "min-h-11 rounded-md border border-steel-light bg-bay px-3 text-chalk";

export function App() {
  const [user, setUser] = useState<string | null | undefined>(undefined); // undefined until known
  const [problem, setProblem] = useState("");

  useEffect(() => {
    const stop = new AbortController();
    api.me(stop.signal).then(
      (answer) => setUser(answer.user),
      (error) => {
        if (stop.signal.aborted) return;
        setUser(null);
        if (!(error instanceof api.ApiError && error.status === 401)) setProblem(error.message);
      },
    );
    return () => stop.abort();
  }, []);

  if (user === undefined) return <div className="floor-grid min-h-dvh" aria-busy="true" />;
  if (user === null) return <Login problem={problem} onLogin={(name) => (setProblem(""), setUser(name))} />;
  return <Dashboard user={user} onLogout={(why = "") => (setProblem(why), setUser(null))} />;
}

function Login({ problem, onLogin }: { problem: string; onLogin: (user: string) => void }) {
  const [error, setError] = useState(problem);
  const [busy, setBusy] = useState(false);

  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setBusy(true);
    setError("");
    try {
      onLogin((await api.login(String(form.get("user")), String(form.get("password")))).user);
    } catch (reason) {
      const wrong = reason instanceof api.ApiError && reason.status === 401;
      setError(wrong ? "This user and password do not match." : (reason as Error).message);
      setBusy(false);
    }
  };

  return (
    <main className="floor-grid grid min-h-dvh place-items-center px-6 py-12">
      <form onSubmit={submit} className="w-full max-w-sm rounded-lg border border-steel bg-bay-deep p-7">
        <Mark className="size-10" />
        <h1 className="mt-5 text-2xl font-bold tracking-tight">BOOM STACK dashboard</h1>
        <label className="mt-6 block text-sm">
          User
          <input name="user" autoComplete="username" autoCapitalize="none" spellCheck={false} required maxLength={60} className={`${FIELD} mt-1.5 w-full text-base`} />
        </label>
        <label className="mt-4 block text-sm">
          Password
          <input name="password" type="password" autoComplete="current-password" required className={`${FIELD} mt-1.5 w-full text-base`} />
        </label>
        <p role="alert" className="mt-3 min-h-5 text-sm text-block">{error}</p>
        <button disabled={busy} className="mt-2 min-h-11 w-full rounded-full bg-hazard font-semibold text-ink hover:bg-hazard-ink disabled:opacity-60">
          {busy ? "Logging in…" : "Log in"}
        </button>
      </form>
    </main>
  );
}

function Dashboard({ user, onLogout }: { user: string; onLogout: (why?: string) => void }) {
  const [lane, setLane] = useState<Lane>(() => (window.location.hash === "#packages" ? "packages" : "ai"));
  const [days, setDays] = useState(7);
  const [machine, setMachine] = useState("");
  const [data, setData] = useState<{ summary: api.Summary; days: number; today: string } | null>(null);
  const [wait, setWait] = useState(false); // the numbers are for other filters than those that are set
  const [problem, setProblem] = useState("");
  const [tick, setTick] = useState(0);

  const failed = useCallback(
    (error: unknown) => {
      if (error instanceof api.ApiError && error.status === 401) onLogout("Your login has ended. Log in again.");
      else setProblem(error instanceof Error ? error.message : "Something went wrong.");
    },
    // The parent makes a new function on every render, but it always does the same.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [],
  );

  useEffect(() => {
    const stop = new AbortController();
    api.summary({ days, machine }, stop.signal).then(
      (summary) => {
        if (stop.signal.aborted) return;
        setData({ summary, days, today: dayOf(new Date()) });
        setWait(false);
        setProblem("");
      },
      (error) => {
        if (!stop.signal.aborted) failed(error);
      },
    );
    return () => stop.abort();
  }, [days, machine, tick, failed]);

  // New events show up by themselves, but only while somebody can see the page.
  useEffect(() => {
    const look = () => {
      if (document.visibilityState === "visible") setTick((n) => n + 1);
    };
    const timer = window.setInterval(look, REFRESH_MS);
    document.addEventListener("visibilitychange", look);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", look);
    };
  }, []);

  const open = (next: Lane) => {
    setLane(next);
    window.history.replaceState(null, "", `#${next}`);
  };
  const leave = async () => {
    try {
      await api.logout();
      onLogout();
    } catch (error) {
      failed(error);
    }
  };

  const summary = data?.summary;
  const outcomes = lane === "ai" ? AI_OUTCOMES : PACKAGE_OUTCOMES;
  const scope = { days, machine };

  return (
    <div className="floor-grid min-h-dvh pb-16">
      <header className="mx-auto flex max-w-304 flex-wrap items-center gap-x-6 gap-y-2 px-5 py-4 md:px-10">
        <h1 className="flex items-center gap-3 text-lg font-bold tracking-tight">
          <Mark className="size-8" />
          <span translate="no" className="font-stretch-85%">BOOM STACK</span>
          <span className="sr-only">dashboard</span>
        </h1>
        <nav aria-label="Dashboard" className="flex gap-1">
          {LANES.map(({ id, label }) => (
            <button
              key={id}
              type="button"
              aria-current={lane === id ? "page" : undefined}
              onClick={() => open(id)}
              className="min-h-11 rounded-full px-4 text-sm text-fog hover:text-chalk aria-[current=page]:bg-steel aria-[current=page]:text-chalk"
            >
              {label}
            </button>
          ))}
        </nav>
        <p className="ml-auto flex items-center gap-4 text-sm text-fog">
          <span className="wrap-anywhere">{user}</span>
          <button type="button" onClick={leave} className="min-h-11 text-chalk underline-offset-4 hover:underline">Log out</button>
        </p>
      </header>

      <main className="mx-auto max-w-304 px-5 md:px-10">
        <div className="flex flex-wrap items-center gap-3 py-4 text-sm">
          <select aria-label="Period" value={days} onChange={(event) => (setDays(Number(event.target.value)), setWait(true))} className={FIELD}>
            {PERIODS.map((period) => (
              <option key={period.days} value={period.days}>{period.label}</option>
            ))}
          </select>
          <select aria-label="Machine" value={machine} onChange={(event) => (setMachine(event.target.value), setWait(true))} className={`${FIELD} max-w-60`}>
            <option value="">All machines</option>
            {summary?.machines.map(({ name }) => (
              <option key={name} value={name}>{name}</option>
            ))}
          </select>
          <p role="status" className="text-warn">{problem && `${problem} The numbers below can be old.`}</p>
        </div>

        {summary && data && (
          <div aria-busy={wait} className={`grid gap-5 transition-opacity duration-150 lg:grid-cols-2 ${wait ? "opacity-60" : ""}`}>
            <Overview lane={lane} summary={summary} days={data.days} today={data.today} />
            <Events key={lane} lane={lane} scope={scope} outcomes={outcomes} tick={tick} onError={failed} />
            <Machines machines={summary.machines} />
          </div>
        )}
      </main>
    </div>
  );
}

function Overview({ lane, summary, days, today }: { lane: Lane; summary: api.Summary; days: number; today: string }) {
  const outcomes = lane === "ai" ? AI_OUTCOMES : PACKAGE_OUTCOMES;
  const { outcomes: counts, byDay } = lane === "ai" ? summary.ai : summary.packages;
  const total = counts.reduce((sum, c) => sum + c.count, 0);
  if (!total) {
    return (
      <Card title={lane === "ai" ? "No AI calls in this period" : "No package checks in this period"} className="lg:col-span-2">
        <p className="max-w-[65ch] text-sm text-fog">
          {lane === "ai" ? "Calls appear here when an app uses the gateway (boomstack ai serve)" : "Checks appear here after boomstack scan or boomstack install"} and the machine sends its events with <code className="text-chalk">boomstack dashboard send --follow</code>.
        </p>
        {lane === "ai" && <Logs logs={summary.logs} />}
      </Card>
    );
  }
  const { usage, apps, services, findings } = summary.ai;
  return (
    <>
      <section aria-label="Totals" className="py-3 lg:col-span-2">
        <p className="mb-6">
          <span className="text-5xl font-bold tracking-tight">{compact(total)}</span>{" "}
          <span className="text-lg text-fog">
            {lane === "ai" ? (total === 1 ? "AI call" : "AI calls") : total === 1 ? "package check" : "package checks"}
            {lane === "ai" && usage.inputTokens + usage.outputTokens > 0 && `, ${compact(usage.inputTokens + usage.outputTokens)} tokens`}
          </span>
        </p>
        <Outcomes outcomes={outcomes} counts={counts} total={total} />
      </section>
      <Card title={lane === "ai" ? "What happened to AI calls" : "What was decided about packages"} className="lg:col-span-2">
        <Chart columns={columns(byDay, days, today)} outcomes={outcomes} unit={lane === "ai" ? "AI calls" : "Package checks"} />
      </Card>
      {lane === "ai" ? (
        <>
          <UsageTable title="Apps" note="As each app calls itself. Nothing proves the name." first="App" rows={apps} missing="Did not say" />
          <UsageTable title="AI services" first="Service" rows={services} missing="Unknown" />
          <Card title="What was found" note="In how many calls.">
            {findings.length ? <Ranked items={findings} name={finding} unit="calls" /> : <Empty>Nothing sensitive in this period.</Empty>}
          </Card>
          <Card title="Use that went around the gateway" note="From network logs that were checked with boomstack ai audit.">
            <Logs logs={summary.logs} />
          </Card>
        </>
      ) : (
        <Card title="Signs that were seen" note="In how many packages. Harmless packages have some too." className="lg:col-span-2">
          {summary.packages.signals.length ? <Ranked items={summary.packages.signals} name={(id) => id} unit="packages" /> : <Empty>None in this period.</Empty>}
        </Card>
      )}
    </>
  );
}

function UsageTable({ title, note, first, rows, missing }: { title: string; note?: string; first: string; rows: api.UsageBy[]; missing: string }) {
  return (
    <Card title={title} note={note}>
      <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={title}>
        <table className="w-full text-sm">
          <thead className="border-b border-steel">
            <tr>
              <th className="py-2 pr-3 text-left font-medium">{first}</th>
              {["Calls", "At risk", "Blocked", "Tokens"].map((name) => (
                <th key={name} className="py-2 pl-3 text-right font-medium whitespace-nowrap">{name}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.name ?? ""} className="border-b border-steel/60 last:border-0">
                <th scope="row" className="py-2 pr-3 text-left font-normal wrap-anywhere">{row.name ?? <span className="text-fog">{missing}</span>}</th>
                <td className="py-2 pl-3 text-right tabular-nums">{full(row.calls)}</td>
                <td className="py-2 pl-3 text-right tabular-nums">{full(row.guarded + row.rerouted + row.unguarded + row.blocked)}</td>
                <td className="py-2 pl-3 text-right tabular-nums">{full(row.blocked)}</td>
                <td className="py-2 pl-3 text-right tabular-nums">{compact(row.inputTokens + row.outputTokens)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

function Logs({ logs }: { logs: api.Summary["logs"] }) {
  if (!logs.length) return <Empty>No network log was checked in this period.</Empty>;
  return (
    <ul className="space-y-3 text-sm">
      {logs.map((log) => (
        <li key={`${log.machine} ${log.at}`}>
          <p className="text-fog">
            {ago(log.at)} on <span className="wrap-anywhere">{log.machine}</span>
          </p>
          <p>
            {log.totals
              .filter((t) => !t.name.startsWith("lines"))
              .map((t) => `${full(t.count)} ${t.name}`)
              .join(", ") || "No AI service in the log"}
          </p>
        </li>
      ))}
    </ul>
  );
}

function Machines({ machines }: { machines: api.Machine[] }) {
  return (
    <Card title="Machines" note="When each one last sent something." className="lg:col-span-2">
      {machines.length ? (
        <ul className="grid gap-x-10 gap-y-3 text-sm sm:grid-cols-2 lg:grid-cols-3">
          {machines.map(({ name, lastSeen }) => (
            <li key={name} className="flex justify-between gap-4">
              <span className="min-w-0 wrap-anywhere">{name}</span>
              <span className="shrink-0 text-fog">{lastSeen ? ago(lastSeen) : "never"}</span>
            </li>
          ))}
        </ul>
      ) : (
        <Empty>No machine may send events yet. Add one with the server's add-machine command.</Empty>
      )}
    </Card>
  );
}
