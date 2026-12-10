import { describe, expect, it } from "vitest";
import { conveyorModel, stampWord } from "./conveyor";
import { samples } from "./samples";
import type { Report } from "./types";

const report = (id: string): Report => structuredClone(samples.find((s) => s.id === id)!.report);
const index = (r: Report, id: string) => (r.stages ?? []).findIndex((s) => s.id === id);

describe("conveyorModel", () => {
  it("stops a blocked package at Policy with the gate shut", () => {
    const r = report("install-script");
    const model = conveyorModel(r);
    expect(model.stop).toBe(index(r, "policy"));
    expect(model.gate).toBe(index(r, "policy"));
    expect(model.gateOpen).toBe(false);
  });

  it("lets an installed package through the open gate to Install gate", () => {
    const r = report("install-executed");
    const model = conveyorModel(r);
    expect(model.stop).toBe(index(r, "install"));
    expect(model.gateOpen).toBe(true);
  });

  it("opens the gate for an allowed scan but stops at Policy, because a scan installs nothing", () => {
    const r = report("allowed-scan");
    const model = conveyorModel(r);
    expect(model.stop).toBe(index(r, "policy"));
    expect(model.gateOpen).toBe(true);
  });

  it("lights stages that ran: on the way for those up to the stop, at the end for the audit log", () => {
    const r = report("install-script");
    const model = conveyorModel(r);
    const byId = Object.fromEntries(model.stages.map((s) => [s.id, s]));
    expect(byId.interception.light).toBe("travel");
    expect(byId.resolution.light).toBe("none"); // skipped
    expect(byId.ml.light).toBe("none"); // disabled
    expect(byId.install.light).toBe("none"); // skipped
    expect(byId.audit.light).toBe("end");
  });

  it("shows an unknown stage status as other, keeping its own word", () => {
    const r = report("install-script");
    r.stages![0].status = "paused";
    const stage = conveyorModel(r).stages[0];
    expect(stage.status).toBe("other");
    expect(stage.word).toBe("paused");
  });

  it("copes with a report that has no Policy stage", () => {
    const r = report("install-script");
    r.stages = r.stages!.filter((s) => s.id !== "policy");
    const model = conveyorModel(r);
    expect(model.stop).toBe(r.stages.length - 1);
  });
});

describe("stampWord", () => {
  it("stamps Unknown for an unfinished scan, never a safe word", () => {
    expect(stampWord(report("archive-bomb"))).toEqual({ word: "Unknown", tone: "unknown" });
  });
  it("stamps the effective verdict otherwise", () => {
    expect(stampWord(report("install-script"))).toEqual({ word: "Block", tone: "block" });
    expect(stampWord(report("typosquat"))).toEqual({ word: "Block", tone: "block" });
    expect(stampWord(report("install-executed"))).toEqual({ word: "Allow", tone: "allow" });
  });
  it("stamps an unknown verdict with its own word in grey", () => {
    const r = report("install-script");
    r.decision!.effective_action = "quarantine";
    expect(stampWord(r)).toEqual({ word: "quarantine", tone: "other" });
  });
});
