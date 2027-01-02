// The names of outcomes and findings as people read them, and the colour of each outcome.
export interface Outcome {
  id: string;
  label: string;
  color: string;
  explain: string;
}

// In the order they are stacked. Neighbours differ enough for readers who are colour-blind:
// checked with the data-visualisation palette validator against the card colour (#08121f). Grey is
// for what needs no attention.
export const AI_OUTCOMES: Outcome[] = [
  { id: "clean", label: "Nothing found", color: "#5f7894", explain: "Sent as it was: nothing sensitive was found, or the policy allows it." },
  { id: "guarded", label: "Guarded", color: "#12a383", explain: "Sent after sensitive parts were taken out." },
  { id: "unguarded", label: "Only logged", color: "#c98a00", explain: "Sent unchanged although something was found, because the policy is not enforced yet." },
  { id: "rerouted", label: "Rerouted", color: "#8f7cf0", explain: "Answered by a local AI instead of the service that was asked." },
  { id: "blocked", label: "Blocked", color: "#e5484d", explain: "Not sent at all." },
];
export const PACKAGE_OUTCOMES: Outcome[] = [
  { id: "allow", label: "Allowed", color: "#5f7894", explain: "The risk was low enough for the policy." },
  { id: "warn", label: "Warned", color: "#c98a00", explain: "A person has to confirm before it is installed." },
  { id: "failed", label: "Not checked", color: "#8f7cf0", explain: "The run stopped with an error, for example because there is no such package." },
  { id: "block", label: "Blocked", color: "#e5484d", explain: "Not installed." },
];

const FINDINGS: Record<string, string> = {
  "secret.private_key": "Private key",
  "secret.api_key": "API key or token",
  "secret.password": "Password",
  "personal.card": "Payment card number",
  "personal.aadhaar": "Aadhaar number",
  "personal.iban": "Bank account (IBAN)",
  "personal.ssn": "Social security number",
  "personal.pan": "Indian tax number (PAN)",
  "personal.email": "Email address",
  "personal.phone": "Phone number",
  "personal.bulk": "Data of many people",
  "confidential.marker": "Text marked confidential",
  "content.file": "File that cannot be checked",
  "service.unapproved": "Service nobody approved",
  "service.blocked": "Service the policy blocks",
  "service.lookalike": "Address that imitates a service",
  "service.unencrypted": "Address without encryption",
};
export const finding = (id: string): string => (Object.hasOwn(FINDINGS, id) ? FINDINGS[id] : id);

const FULL = new Intl.NumberFormat("en");
const COMPACT = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 });
export const full = (n: number): string => FULL.format(n);
export const compact = (n: number): string => (n < 10_000 ? FULL.format(n) : COMPACT.format(n));
export const share = (part: number, whole: number): string => {
  if (!whole || !part) return "0%";
  const percent = (100 * part) / whole;
  return percent < 1 ? "<1%" : percent > 99 && part < whole ? ">99%" : `${Math.round(percent)}%`;
};

const RELATIVE = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
export function ago(iso: string, now = Date.now()): string {
  const minutes = Math.round((new Date(iso).getTime() - now) / 60_000);
  if (minutes > -1) return "just now";
  if (minutes > -60) return RELATIVE.format(minutes, "minute");
  if (minutes > -60 * 24) return RELATIVE.format(Math.round(minutes / 60), "hour");
  return RELATIVE.format(Math.round(minutes / 1440), "day");
}
const MOMENT = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
export const moment = (iso: string): string => MOMENT.format(new Date(iso));

/** How the fields of the dashboard look. iPhones zoom into fields with text below 16px. */
export const FIELD = "min-h-11 rounded-md border border-steel-light bg-bay px-3 text-base text-chalk lg:text-sm";
