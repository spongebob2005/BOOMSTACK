// The four reasons a file cannot be shown, in the order they are checked.
export function validateReport(value: unknown): string | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return "This file is not a report: it does not hold a JSON object.";
  }
  const report = value as Record<string, unknown>;
  if (typeof report.schema !== "string" || !report.schema.startsWith("boomstack.report/")) {
    return "This file is not a BOOM STACK report: its schema field does not name one.";
  }
  if (report.schema !== "boomstack.report/v1") {
    return `This page reads boomstack.report/v1, and this file is ${report.schema}.`;
  }
  if (!Array.isArray(report.stages) || !report.decision || !report.risk) {
    return "This report is missing its stages, risk or decision, so it cannot be shown.";
  }
  return null;
}
