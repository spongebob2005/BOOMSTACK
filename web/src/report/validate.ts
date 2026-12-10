// Where a report comes from: every refusal ends with it, so the reader knows what to open instead.
export const OPEN_A_REPORT = "Open the file that boomstack writes with --json-out FILE.";

// The four reasons a file cannot be shown, in the order they are checked.
export function validateReport(value: unknown): string | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return `This file is not a report: it does not hold a JSON object. ${OPEN_A_REPORT}`;
  }
  const report = value as Record<string, unknown>;
  if (typeof report.schema !== "string" || !report.schema.startsWith("boomstack.report/")) {
    return `This file is not a BOOM STACK report: its schema field does not name one. ${OPEN_A_REPORT}`;
  }
  if (report.schema !== "boomstack.report/v1") {
    return `This page reads boomstack.report/v1, and this file is ${report.schema}. Open a report from a BOOM STACK that writes v1.`;
  }
  if (!Array.isArray(report.stages) || !report.decision || !report.risk) {
    return `This report is missing its stages, risk or decision, so it cannot be shown. ${OPEN_A_REPORT}`;
  }
  return null;
}
