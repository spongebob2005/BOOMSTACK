// What the dashboard shows. Where the data comes from, and what is around it, is up to the page.
import { useCallback, useEffect, useState, type ReactNode } from "react";
import * as api from "./api";
import { columns, dayOf } from "./columns";
import { Events } from "./Events";
import { Card, Chart, Empty, Outcomes, Ranked } from "./parts";
import { AI_OUTCOMES, FIELD, PACKAGE_OUTCOMES, ago, compact, finding, full } from "./words";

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

interface Props {
  source: api.Source;
  /** Called when the source no longer accepts the login. */
  onEnded?: () => void;
  /** Puts the two parts on the page: the buttons that choose what is shown, and everything else. */
  children: (lanes: ReactNode, body: ReactNode) => ReactNode;
}

export function Dashboard({ source, onEnded, children }: Props) {
  const [lane, setLane] = useState<Lane>(() => (window.location.hash === "#packages" ? "packages" : "ai"));
  const [days, setDays] = useState(7);
  const [machine, setMachine] = useState("");
  const [data, setData] = useState<{ summary: api.Summary; days: number; today: string } | null>(null);
  const [wait, setWait] = useState(false); // the numbers are for other filters than those that are set
  const [problem, setProblem] = useState("");
  const [tick, setTick] = useState(0);

  const failed = useCallback(
    (error: unknown) => {
      if (error instanceof api.ApiError && error.status === 401) onEnded?.();
      else setProblem(error instanceof Error ? error.message : "Something went wrong.");
    },
    // The parent makes a new function on every render, but it always does the same.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [],
  );

  useEffect(() => {
    const stop = new AbortController();
    source.summary({ days, machine }, stop.signal).then(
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
  }, [source, days, machine, tick, failed]);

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

  const summary = data?.summary;
  const outcomes = lane === "ai" ? AI_OUTCOMES : PACKAGE_OUTCOMES;
  const scope = { days, machine };

  return children(
    <nav aria-label="Dashboard" className="flex gap-1">
      {LANES.map(({ id, label }) => (
        <button
          key={id}
          type="button"
          aria-current={lane === id ? "page" : undefined}
          onClick={() => open(id)}
          className="min-h-11 rounded-full px-4 text-sm text-fog hover:text-chalk aria-[current=page]:bg-steel aria-[current=page]:text-chalk forced-colors:aria-[current=page]:underline"
        >
          {label}
        </button>
      ))}
    </nav>,
    <>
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
          <Events key={lane} source={source} lane={lane} scope={scope} outcomes={outcomes} tick={tick} onError={failed} />
          <Machines machines={summary.machines} />
        </div>
      )}
    </>,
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
          <span className="mr-1 text-5xl font-bold tracking-tight">{compact(total)}</span>{" "}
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
      <div className="overflow-x-auto" tabIndex={0} role="group" aria-label={`${title}, table`}>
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
