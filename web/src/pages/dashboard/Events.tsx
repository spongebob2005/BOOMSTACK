// The single decisions, newest first.
import { useEffect, useRef, useState } from "react";
import { ApiError, type AiEvent, type Page, type PackageEvent, type Scope, type Source } from "./api";
import { Card, Empty, Swatch } from "./parts";
import { FIELD, finding, full, moment, type Outcome } from "./words";

const HEAD = "px-3 py-2 text-left font-medium whitespace-nowrap first:pl-0";
const CELL = "px-3 py-2.5 align-top first:pl-0";

interface Props {
  source: Source;
  lane: "ai" | "packages";
  scope: Scope;
  outcomes: Outcome[];
  tick: number; // changes when it is time to look again
  onError: (error: unknown) => void;
}

export function Events({ source, lane, scope, outcomes, tick, onError }: Props) {
  const [outcome, setOutcome] = useState("");
  const [page, setPage] = useState<Page<AiEvent & PackageEvent> | null>(null);
  const [more, setMore] = useState<"idle" | "loading" | "failed">("idle");
  const { days, machine } = scope;
  const wanted = `${lane} ${days} ${machine} ${outcome}`;
  const showing = useRef("");
  const extended = useRef(false); // older pages were loaded, which a refresh would throw away

  useEffect(() => {
    if (extended.current && showing.current === wanted) return;
    const stop = new AbortController();
    source.events<AiEvent & PackageEvent>(lane, { days, machine }, outcome, null, stop.signal).then(
      (first) => {
        if (stop.signal.aborted) return;
        showing.current = wanted;
        extended.current = false;
        setMore("idle");
        setPage(first);
      },
      (error) => {
        if (!stop.signal.aborted) onError(error);
      },
    );
    return () => stop.abort();
  }, [source, lane, days, machine, outcome, tick, wanted, onError]);

  const older = async () => {
    if (!page?.next) return;
    setMore("loading");
    try {
      const next = await source.events<AiEvent & PackageEvent>(lane, scope, outcome, page.next);
      if (showing.current !== wanted) return;
      extended.current = true;
      setPage({ events: [...page.events, ...next.events], next: next.next });
      setMore("idle");
    } catch (error) {
      setMore("failed");
      if (error instanceof ApiError && error.status === 401) onError(error);
    }
  };

  return (
    <Card title={lane === "ai" ? "AI calls" : "Package checks"} className="lg:col-span-2">
      <label className="flex flex-wrap items-center gap-3 text-sm text-fog">
        Result
        <select value={outcome} onChange={(event) => setOutcome(event.target.value)} className={FIELD}>
          <option value="">All</option>
          {outcomes.map((o) => (
            <option key={o.id} value={o.id}>{o.label}</option>
          ))}
        </select>
      </label>
      {page && page.events.length === 0 && <Empty>Nothing in this period.</Empty>}
      {page && page.events.length > 0 && (
        <>
          <p className="mt-3 text-sm text-fog lg:hidden">Scroll the table sideways to see every column.</p>
          <div className="mt-3 overflow-x-auto" tabIndex={0} role="group" aria-label={lane === "ai" ? "AI calls, table" : "Package checks, table"}>
            <table className="w-full min-w-3xl text-sm">
              <thead className="border-b border-steel">
                <tr>
                  <th className={HEAD}>Time</th>
                  <th className={HEAD}>Result</th>
                  {(lane === "ai" ? ["App", "Service", "Found", "Tokens"] : ["Package", "Risk", "Signs"]).map((name) => (
                    <th key={name} className={`${HEAD} ${name === "Tokens" || name === "Risk" ? "text-right" : ""}`}>{name}</th>
                  ))}
                  <th className={HEAD}>Machine</th>
                </tr>
              </thead>
              <tbody>
                {page.events.map((event) => {
                  const result = outcomes.find((o) => o.id === event.outcome);
                  return (
                    <tr key={event.id} className="border-b border-steel/60 last:border-0">
                      <td className={`${CELL} whitespace-nowrap text-fog tabular-nums`}><time dateTime={event.at}>{moment(event.at)}</time></td>
                      <td className={`${CELL} whitespace-nowrap`}>
                        <span className="flex items-center gap-2">
                          {result && <Swatch color={result.color} />}
                          {result?.label ?? event.outcome}
                        </span>
                      </td>
                      {lane === "ai" ? <AiCells event={event} /> : <PackageCells event={event} />}
                      <td className={`${CELL} wrap-anywhere`}>{event.machine}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}
      {page?.next && (
        <button type="button" onClick={older} disabled={more === "loading"} className="mt-4 min-h-11 rounded-full border border-steel-light px-5 text-sm hover:border-chalk disabled:opacity-60">
          {more === "loading" ? "Loading…" : "Show older"}
        </button>
      )}
      {more === "failed" && <p role="alert" className="mt-2 text-sm text-warn">The older entries could not be loaded. Try again.</p>}
    </Card>
  );
}

function AiCells({ event }: { event: AiEvent }) {
  const tokens = event.answer?.tokens;
  return (
    <>
      <td className={`${CELL} wrap-anywhere`}>{event.app ?? <span className="text-fog">Did not say</span>}</td>
      <td className={`${CELL} wrap-anywhere`}>
        {event.service}
        {event.outcome === "rerouted" && event.sentTo && <span className="block text-fog">answered by {event.sentTo}</span>}
      </td>
      <td className={`${CELL} max-w-80 wrap-anywhere`}>
        {event.findings.map((f) => `${finding(f.name)}${f.count > 1 ? ` ×${full(f.count)}` : ""}`).join(", ") || <span className="text-fog">Nothing</span>}
        {event.outcome === "blocked" && event.reason && <span className="block text-fog">{event.reason}</span>}
      </td>
      <td className={`${CELL} text-right whitespace-nowrap tabular-nums`}>{tokens ? full(tokens.input + tokens.output) : <span className="text-fog">–</span>}</td>
    </>
  );
}

function PackageCells({ event }: { event: PackageEvent }) {
  const others = event.stoppedBy.filter((d) => d.name !== event.name);
  return (
    <>
      <td className={`${CELL} wrap-anywhere`}>
        {event.name ? <code className="text-[0.8125rem]">{event.name}@{event.version}</code> : <span className="text-fog">Not found or not readable</span>}
        <span className="block text-fog">
          {event.command} with {event.manager}
          {event.installed && ", installed"}
        </span>
      </td>
      <td className={`${CELL} text-right tabular-nums`}>{event.score === null ? <span className="text-fog">–</span> : event.score.toFixed(2)}</td>
      <td className={`${CELL} max-w-80 wrap-anywhere`}>
        {event.error ?? (event.signals.length ? <code className="text-[0.8125rem]">{event.signals.join(", ")}</code> : <span className="text-fog">None</span>)}
        {others.length > 0 && <span className="block text-fog">Because of {others.slice(0, 3).map((d) => `${d.name}@${d.version}`).join(", ")}{others.length > 3 && ` and ${others.length - 3} more`}</span>}
      </td>
    </>
  );
}
