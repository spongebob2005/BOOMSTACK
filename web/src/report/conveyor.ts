// What the checkpoint shows for a report: where the crate stops, whether the gate opens, and which
// station lamps light. Pure, so the drawing and the motion both follow the same rules.
import { STAGE_STATUSES, type Report, type StageStatus } from "./types";
import { effectiveVerdict, known } from "./verdict";

export const STATUS_WORDS: Record<Exclude<StageStatus, "other">, string> = {
  ok: "done",
  warn: "warning",
  failed: "failed",
  skipped: "skipped",
  disabled: "off",
};

export interface Station {
  key: string; // stable React key, even for stages without an id
  id: string;
  label: string;
  status: StageStatus;
  word: string;
  detail: string;
  // travel: lit when the crate reaches it; end: ran, lit once the verdict is in; none: did not run
  light: "travel" | "end" | "none";
}

export interface ConveyorModel {
  stages: Station[];
  stop: number; // index the crate stops at
  gate: number; // index of the Policy station; the gate stands just after it
  gateOpen: boolean;
}

const RAN: StageStatus[] = ["ok", "warn", "failed"];

export function conveyorModel(report: Report): ConveyorModel {
  const raw = Array.isArray(report.stages) ? report.stages : [];
  const verdict = effectiveVerdict(report);
  const ids = raw.map((s) => (typeof s?.id === "string" ? s.id : ""));
  const policy = ids.indexOf("policy");
  const install = ids.indexOf("install");
  const installed = install >= 0 && raw[install]?.status === "ok";

  let stop = policy >= 0 ? policy : raw.length - 1;
  if (verdict === "allow" && installed) stop = install;

  const stages = raw.map((stage, i): Station => {
    const status = known(stage?.status, STAGE_STATUSES);
    const ran = RAN.includes(status);
    return {
      key: `${i}-${ids[i]}`,
      id: ids[i],
      label: typeof stage?.label === "string" && stage.label ? stage.label : ids[i] || `Stage ${i + 1}`,
      status,
      word: status === "other" ? String(stage?.status ?? "unknown") : STATUS_WORDS[status],
      detail: typeof stage?.detail === "string" ? stage.detail : "",
      light: !ran ? "none" : i <= stop ? "travel" : "end",
    };
  });

  return { stages, stop: Math.max(stop, 0), gate: policy >= 0 ? policy : stop, gateOpen: verdict === "allow" };
}

export type Tone = "allow" | "warn" | "block" | "unknown" | "other";

// The word stamped on a report. An unfinished scan is stamped Unknown, never with a safe word.
export function stampWord(report: Report): { word: string; tone: Tone } {
  if (report.risk?.band === "unknown") return { word: "Unknown", tone: "unknown" };
  const verdict = effectiveVerdict(report);
  if (verdict === "other") return { word: String(report.decision?.effective_action ?? "No verdict"), tone: "other" };
  return { word: verdict[0].toUpperCase() + verdict.slice(1), tone: verdict };
}
