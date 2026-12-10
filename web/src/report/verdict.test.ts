import { describe, expect, it } from "vitest";
import { commandLine, effectiveVerdict, known, verdictNotes } from "./verdict";
import { samples } from "./samples";
import type { Report } from "./types";

const sample = (id: string) => {
  const found = samples.find((s) => s.id === id);
  if (!found) throw new Error(`no sample ${id}`);
  return structuredClone(found.report);
};

describe("samples", () => {
  it("lists the seven real runs in story order", () => {
    expect(samples.map((s) => s.id)).toEqual([
      "install-script",
      "typosquat",
      "archive-bomb",
      "path-traversal",
      "allowed-scan",
      "install-dry-run",
      "install-executed",
    ]);
  });
});

describe("known", () => {
  it("keeps a listed value and turns anything else into other", () => {
    expect(known("ok", ["ok", "warn"] as const)).toBe("ok");
    expect(known("maybe", ["ok"] as const)).toBe("other");
    expect(known(undefined, ["ok"] as const)).toBe("other");
  });
});

describe("effectiveVerdict", () => {
  it("is the decision's effective action for every sample", () => {
    for (const s of samples) expect(effectiveVerdict(s.report)).toBe(s.report.decision?.effective_action);
  });
});

describe("commandLine", () => {
  it("rebuilds the command each sample came from", () => {
    expect(commandLine(sample("install-script"))).toBe("boomstack scan ./fixtures/bs-fixture-install-remote-1.0.0.tgz");
    expect(commandLine(sample("allowed-scan"))).toBe("boomstack scan express@5.2.1");
    expect(commandLine(sample("install-dry-run"))).toBe("boomstack install npm express@5.2.1");
    expect(commandLine(sample("install-executed"))).toBe("boomstack install npm express@5.2.1 --execute");
  });
});

describe("verdictNotes", () => {
  it("explains a Warn nobody confirmed", () => {
    expect(verdictNotes(sample("typosquat"))).toContain(
      "The policy said Warn. Nobody confirmed it, so the package counts as blocked.",
    );
  });

  it("says when an unfinished scan left the risk unknown", () => {
    expect(verdictNotes(sample("archive-bomb"))).toContain("Risk unknown: the scan did not finish");
  });

  it("names the rule and policy version", () => {
    const report = sample("install-script");
    expect(verdictNotes(report)).toContain(
      `Rule ${report.decision?.rule_id} in policy ${report.decision?.policy_version}.`,
    );
  });

  it("warns when the policy allowed a package but the install failed (exit 5)", () => {
    const report: Report = sample("install-executed");
    report.exit_code = 5;
    report.install!.post_check!.status = "failed";
    expect(verdictNotes(report)).toContain("Allowed by the policy, but the install failed.");
  });

  it("says nothing about a failed install when the install passed", () => {
    expect(verdictNotes(sample("install-executed"))).not.toContain("Allowed by the policy, but the install failed.");
  });
});
