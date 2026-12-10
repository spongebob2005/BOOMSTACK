import { describe, expect, it } from "vitest";
import { validateReport } from "./validate";
import { samples } from "./samples";

describe("validateReport", () => {
  it("refuses something that is not a JSON object", () => {
    expect(validateReport([])).toBe("This file is not a report: it does not hold a JSON object. Open the file that boomstack writes with --json-out FILE.");
    expect(validateReport(null)).toBe("This file is not a report: it does not hold a JSON object. Open the file that boomstack writes with --json-out FILE.");
  });

  it("refuses an object that names no BOOM STACK schema", () => {
    expect(validateReport({ schema: "other" })).toBe(
      "This file is not a BOOM STACK report: its schema field does not name one. Open the file that boomstack writes with --json-out FILE.",
    );
  });

  it("refuses another report version by name", () => {
    expect(validateReport({ schema: "boomstack.report/v2" })).toBe(
      "This page reads boomstack.report/v1, and this file is boomstack.report/v2. Open a report from a BOOM STACK that writes v1.",
    );
  });

  it("refuses a v1 report without stages, risk or decision", () => {
    expect(validateReport({ schema: "boomstack.report/v1", stages: [], risk: {} })).toBe(
      "This report is missing its stages, risk or decision, so it cannot be shown. Open the file that boomstack writes with --json-out FILE.",
    );
  });

  it("accepts every real sample", () => {
    for (const sample of samples) expect(validateReport(sample.report)).toBeNull();
  });
});
