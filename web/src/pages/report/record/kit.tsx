// Building blocks for the inspection record. Every value a report holds is marked with
// data-field="<its path>" (paths from tools/fields.json), so a test can prove each field is shown.
// Report text is attacker-controlled: it only ever reaches the page as React text children.
import type { ElementType, ReactNode } from "react";
import { cn } from "@/lib/utils";
import type { Tone } from "@/report/conveyor";

export const text = (value: unknown) => (value === null || value === undefined ? "" : String(value));
export const list = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);
export const obj = (value: unknown): Record<string, unknown> =>
  value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
export const isMissing = (value: unknown) => value === null || value === undefined;
export const orNone = (value: unknown, word = "none") => (isMissing(value) || value === "" ? word : text(value));
export const yesNo = (value: unknown) => (value === true ? "yes" : value === false ? "no" : orNone(value));
const NUMBER = new Intl.NumberFormat("en");
// A count or size as people read it (1,284), or the raw value when it is not a number.
export const count = (value: unknown) => (typeof value === "number" && Number.isFinite(value) ? NUMBER.format(value) : orNone(value));
export const ms = (value: unknown) => (isMissing(value) ? "none" : `${count(value)} ms`);

export function unit(value: unknown) {
  const number = Number(value);
  return Number.isFinite(number) ? Math.min(1, Math.max(0, number)) : 0;
}
// A score as the report gives it, even outside 0..1: clamping would hide a broken report. Only
// positions on the gauge are clamped (unit).
export function fixed(value: unknown, digits = 2) {
  const number = Number(value);
  return isMissing(value) || !Number.isFinite(number) ? "not given" : number.toFixed(digits);
}

export function bytes(value: unknown) {
  const number = Number(value);
  if (isMissing(value) || !Number.isFinite(number)) return "";
  if (number < 1024) return `${number} bytes`;
  if (number < 1024 * 1024) return `${(number / 1024).toFixed(1)} KB`;
  return `${(number / 1024 / 1024).toFixed(1)} MB`;
}

// Only words from these fixed lists become colours; anything else is grey with its own word.
const BAND_TONES: Record<string, Tone | "high"> = { low: "allow", medium: "warn", high: "high", critical: "block", unknown: "unknown" };
const SEVERITY_TONES: Record<string, Tone | "high"> = { critical: "block", high: "high", medium: "warn", low: "other", info: "other" };
const STATUS_TONES: Record<string, Tone> = { ok: "allow", warn: "warn", failed: "block", skipped: "other", disabled: "other", passed: "allow" };
const pick = (table: Record<string, Tone | "high">, value: unknown) =>
  typeof value === "string" && Object.hasOwn(table, value) ? table[value] : "other";
export const bandTone = (value: unknown) => pick(BAND_TONES, value);
export const severityTone = (value: unknown) => pick(SEVERITY_TONES, value);
export const statusTone = (value: unknown) => pick(STATUS_TONES, value);

type Tag = "span" | "code" | "dd" | "div" | "li" | "tr" | "td" | "p" | "ul" | "ol" | "dl" | "time";

export function F({ path, as = "span", className, children, ...rest }: { path: string; as?: Tag; className?: string; children?: ReactNode; dateTime?: string }) {
  const Element = as as ElementType;
  return (
    // Code is an identifier (a command, an ID, an excerpt): auto-translate would garble it.
    <Element data-field={path} className={className} translate={as === "code" ? "no" : undefined} {...rest}>
      {children}
    </Element>
  );
}

export function Badge({ path, tone, children, className }: { path?: string; tone: string; children: ReactNode; className?: string }) {
  const classes = cn(
    "inline-flex max-w-full items-center rounded-full border border-current px-2 py-px text-[0.8rem] font-semibold leading-5 [overflow-wrap:break-word]",
    `tone-${tone}`,
    className,
  );
  return path ? (
    <F path={path} className={classes}>
      {children}
    </F>
  ) : (
    <span className={classes}>{children}</span>
  );
}

// One fact: a term and its value.
export function Fact({ path, term, children }: { path: string; term: ReactNode; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[minmax(0,9rem)_minmax(0,1fr)] gap-x-4 border-b border-paper-line py-2 last:border-0">
      <dt className="text-ink-soft">{term}</dt>
      <F as="dd" path={path} className="untrusted min-w-0">
        {children}
      </F>
    </div>
  );
}

// A fact with its term above the value, for dense grids that must hold up at any text size.
export function StackedFact({ path, term, children }: { path: string; term: ReactNode; children: ReactNode }) {
  return (
    <div className="min-w-0 border-b border-paper-line py-1.5">
      <dt className="text-[0.82em] text-ink-soft">{term}</dt>
      <F as="dd" path={path} className="untrusted">
        {children}
      </F>
    </div>
  );
}

export function Facts({ children, className }: { children: ReactNode; className?: string }) {
  return <dl className={cn("text-[0.95rem]", className)}>{children}</dl>;
}

export function Part({ id, path, title, children }: { id: string; path: string; title: ReactNode; children: ReactNode }) {
  return (
    <section id={id} data-field={path} aria-labelledby={`${id}-title`} className="scroll-mt-6 border-t-2 border-ink pt-5">
      <h2 id={`${id}-title`} className="text-2xl font-bold leading-tight [font-stretch:85%]">
        {title}
      </h2>
      <div className="mt-4 space-y-5">{children}</div>
    </section>
  );
}

export const Note = ({ children }: { children: ReactNode }) => <p className="max-w-[68ch] leading-relaxed text-ink-soft">{children}</p>;
export const Missing = ({ what }: { what: string }) => <Note>{what} is not in this report.</Note>;
export const Sub = ({ children }: { children: ReactNode }) => <h3 className="text-lg font-bold">{children}</h3>;
export const Hash = ({ children }: { children: ReactNode }) => <code translate="no" className="font-mono text-[0.82rem] [overflow-wrap:anywhere]">{children}</code>;
