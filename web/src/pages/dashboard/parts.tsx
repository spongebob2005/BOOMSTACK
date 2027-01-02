// The pieces both halves of the dashboard are made of.
import { useId, useState, type ReactNode } from "react";
import type { Count } from "./api";
import { columnLabel, dayLabel, ticks, type Column } from "./columns";
import { compact, full, share, type Outcome } from "./words";

export function Card({ title, note, children, className = "" }: { title: string; note?: string; children: ReactNode; className?: string }) {
  const id = useId();
  return (
    <section aria-labelledby={id} className={`min-w-0 rounded-lg border border-steel bg-bay-deep p-5 ${className}`}>
      <h2 id={id} className="text-base font-semibold">{title}</h2>
      {note && <p className="mt-1 max-w-[65ch] text-sm text-fog">{note}</p>}
      <div className="mt-4">{children}</div>
    </section>
  );
}

export const Empty = ({ children }: { children: ReactNode }) => <p className="py-6 text-sm text-fog">{children}</p>;

export function Swatch({ color }: { color: string }) {
  return <span aria-hidden="true" className="inline-block size-2.5 shrink-0 rounded-[3px] forced-color-adjust-none" style={{ background: color }} />;
}

/** One number per outcome. The label says what it means, so the colour is only a second sign. */
export function Outcomes({ outcomes, counts, total }: { outcomes: Outcome[]; counts: Count[]; total: number }) {
  const count = (id: string) => counts.find((c) => c.name === id)?.count ?? 0;
  return (
    <dl className="grid grid-cols-2 gap-x-6 gap-y-5 sm:grid-cols-3 lg:flex lg:gap-x-12">
      {outcomes.map((outcome) => (
        <div key={outcome.id} title={outcome.explain}>
          <dt className="flex items-center gap-2 text-sm text-fog">
            <Swatch color={outcome.color} />
            {outcome.label}
          </dt>
          <dd className="mt-1 text-2xl font-semibold">
            {compact(count(outcome.id))} <span className="text-sm font-normal text-fog">{share(count(outcome.id), total)}</span>
          </dd>
        </div>
      ))}
    </dl>
  );
}

/** Stacked columns over time, with the same numbers in a table. */
export function Chart({ columns, outcomes, unit }: { columns: Column[]; outcomes: Outcome[]; unit: string }) {
  const [active, setActive] = useState<number | null>(null);
  const scale = ticks(Math.max(...columns.map((c) => c.total)));
  const top = scale[scale.length - 1];
  const used = outcomes.filter((o) => columns.some((c) => c.counts[o.id]));
  const every = Math.ceil(columns.length / 7);
  const shown = active === null ? null : columns[active];
  const place = active === null ? 0 : (active + 0.5) / columns.length;

  return (
    <div>
      <ul aria-label="Colours" className="mb-4 flex flex-wrap gap-x-5 gap-y-1 text-sm text-fog">
        {used.map((o) => (
          <li key={o.id} className="flex items-center gap-2">
            <Swatch color={o.color} />
            {o.label}
          </li>
        ))}
      </ul>
      <div className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3">
        <div aria-hidden="true" className="relative h-52 min-w-6 text-right text-xs text-fog tabular-nums">
          <span className="invisible">{compact(top)}</span>
          {scale.map((n) => (
            <span key={n} className="absolute right-0 translate-y-1/2" style={{ bottom: `${(100 * n) / top}%` }}>
              {compact(n)}
            </span>
          ))}
        </div>
        <div className="relative h-52" onPointerLeave={() => setActive(null)}>
          {scale.map((n) => (
            <div key={n} aria-hidden="true" className="absolute inset-x-0 h-px bg-steel/70" style={{ bottom: `${(100 * n) / top}%` }} />
          ))}
          <div className="absolute inset-0 flex" role="group" aria-label={`${unit} over time. The table below has the same numbers.`}>
            {columns.map((column, i) => (
              <button
                key={column.end}
                type="button"
                aria-label={`${columnLabel(column)}: ${used.map((o) => `${o.label} ${full(column.counts[o.id] ?? 0)}`).join(", ") || "none"}`}
                className="group relative flex h-full min-w-0 flex-1 cursor-default flex-col-reverse items-center rounded-sm focus-visible:outline-offset-0"
                onPointerEnter={() => setActive(i)}
                onFocus={() => setActive(i)}
                onBlur={() => setActive(null)}
              >
                {outcomes
                  .filter((o) => column.counts[o.id])
                  .map((o, j, stack) => (
                    <span
                      key={o.id}
                      className={`w-3/5 max-w-6 min-w-1 forced-color-adjust-none transition-[filter] duration-150 group-hover:brightness-125 ${j === stack.length - 1 ? "rounded-t-sm" : "border-t-2 border-bay-deep"}`}
                      style={{ height: `${(100 * column.counts[o.id]) / top}%`, minHeight: 3, background: o.color }}
                    />
                  ))}
              </button>
            ))}
          </div>
          {shown && (
            <div
              aria-hidden="true"
              className="pointer-events-none absolute top-0 z-10 w-max max-w-56 rounded-md border border-steel-light bg-bay px-3 py-2 text-sm shadow-lg"
              style={place > 0.5 ? { right: `${100 * (1 - place) + 3}%` } : { left: `${100 * place + 3}%` }}
            >
              <p className="text-fog">{columnLabel(shown)}</p>
              {outcomes
                .filter((o) => shown.counts[o.id])
                .map((o) => (
                  <p key={o.id} className="mt-1 flex items-center gap-2">
                    <span className="h-0.5 w-3 forced-color-adjust-none" style={{ background: o.color }} />
                    <strong className="tabular-nums">{full(shown.counts[o.id])}</strong>
                    <span className="text-fog">{o.label}</span>
                  </p>
                ))}
              {shown.total === 0 && <p className="mt-1">None</p>}
            </div>
          )}
        </div>
        <div aria-hidden="true" className="relative col-start-2 mt-2 h-5 text-xs text-fog">
          {columns.map((column, i) =>
            (columns.length - 1 - i) % every === 0 ? (
              <span key={column.end} className={`absolute -translate-x-1/2 whitespace-nowrap last:translate-x-[-75%] ${(columns.length - 1 - i) % (every * 3) ? "hidden sm:inline" : ""}`} style={{ left: `${(100 * (i + 0.5)) / columns.length}%` }}>
                {dayLabel(column.end)}
              </span>
            ) : null,
          )}
        </div>
      </div>
      <details className="mt-3 text-sm">
        <summary className="inline-flex min-h-11 cursor-pointer items-center text-fog hover:text-chalk">Show as a table</summary>
        <div className="max-h-80 overflow-auto" tabIndex={0} role="group" aria-label={`${unit} over time, as a table`}>
          <table className="w-full">
            <thead>
              <tr className="border-b border-steel text-left">
                <th className="py-2 pr-4 font-medium">{columns[0].start === columns[0].end ? "Day" : "Week"}</th>
                {used.map((o) => (
                  <th key={o.id} className="px-2 py-2 text-right font-medium">{o.label}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {[...columns].reverse().map((column) => (
                <tr key={column.end} className="border-b border-steel/60 last:border-0">
                  <th scope="row" className="py-1.5 pr-4 text-left font-normal whitespace-nowrap">{columnLabel(column)}</th>
                  {used.map((o) => (
                    <td key={o.id} className="px-2 py-1.5 text-right tabular-nums">{full(column.counts[o.id] ?? 0)}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  );
}

/** A ranked list; the bar shows how the counts compare. */
export function Ranked({ items, name, unit }: { items: Count[]; name: (id: string) => string; unit: string }) {
  const most = Math.max(...items.map((item) => item.count));
  return (
    <ol className="space-y-3">
      {items.map((item) => (
        <li key={item.name} className="text-sm">
          <div className="flex justify-between gap-4">
            <span className="min-w-0 wrap-anywhere">{name(item.name)}</span>
            <span className="tabular-nums">
              {full(item.count)}
              <span className="sr-only"> {unit}</span>
            </span>
          </div>
          <div aria-hidden="true" className="mt-1.5 h-1.5 rounded-r-full bg-fog forced-color-adjust-none" style={{ width: `${Math.max(1, (100 * item.count) / most)}%` }} />
        </li>
      ))}
    </ol>
  );
}
