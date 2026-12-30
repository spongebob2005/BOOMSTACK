// Turns the counts of the server into columns: one for every day, or for every week of a long period.
import type { DayCount } from "./api";

export interface Column {
  start: string; // first day, 2026-12-30
  end: string; // last day; the same for a column of one day
  counts: Record<string, number>;
  total: number;
}

// Days are counted in UTC here, only to step from one date to the next without clock changes.
const step = (day: string, by: number): string => new Date(Date.parse(`${day}T00:00:00Z`) + by * 86_400_000).toISOString().slice(0, 10);

export const dayOf = (date: Date, timeZone?: string): string => new Intl.DateTimeFormat("en-CA", { timeZone, dateStyle: "short" }).format(date);

export function columns(byDay: DayCount[], days: number, today: string): Column[] {
  const width = days > 31 ? 7 : 1;
  const number = Math.ceil(days / width);
  const made = Array.from({ length: number }, (_, i): Column => {
    const end = step(today, -(number - 1 - i) * width);
    return { start: step(end, 1 - width), end, counts: {}, total: 0 };
  });
  for (const { day, outcome, count } of byDay) {
    // The period starts in the middle of a day, so its first day can lie before the first column.
    const column = made.find((c) => day >= c.start && day <= c.end) ?? (day < made[0].start ? made[0] : made[made.length - 1]);
    column.counts[outcome] = (column.counts[outcome] ?? 0) + count;
    column.total += count;
  }
  return made;
}

/** Marks for the scale: 0, a clean middle and a clean top that is not below the largest value. */
export function ticks(largest: number): number[] {
  if (largest <= 1) return [0, 1];
  if (largest <= 2) return [0, 1, 2];
  const power = 10 ** Math.floor(Math.log10(largest));
  const top = (power === 1 ? [4, 6, 8, 10] : [1, 2, 3, 4, 5, 6, 8, 10]).map((n) => n * power).find((n) => n >= largest)!;
  return top % 2 === 0 ? [0, top / 2, top] : [0, top];
}

const DAY = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
export const dayLabel = (day: string): string => DAY.format(new Date(`${day}T00:00:00Z`));
export const columnLabel = ({ start, end }: Column): string => (start === end ? dayLabel(start) : `${dayLabel(start)} to ${dayLabel(end)}`);
