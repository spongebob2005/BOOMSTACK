// Seven real runs of BOOM STACK, each unedited `--json-out` output (regenerate with
// web/tools/make-samples.sh). The test packages are handmade and harmless: their "malicious"
// scripts only print text, and BOOM STACK never runs them anyway.
import type { Report } from "./types";
import { commandLine } from "./verdict";
import installScript from "../samples/install-script.json";
import typosquat from "../samples/typosquat.json";
import archiveBomb from "../samples/archive-bomb.json";
import pathTraversal from "../samples/path-traversal.json";
import allowedScan from "../samples/allowed-scan.json";
import installDryRun from "../samples/install-dry-run.json";
import installExecuted from "../samples/install-executed.json";

export interface Sample {
  id: string;
  title: string;
  note: string;
  command: string;
  report: Report;
}

const make = (id: string, title: string, note: string, report: unknown): Sample => ({
  id,
  title,
  note,
  command: commandLine(report as Report),
  report: report as Report,
});

export const samples: Sample[] = [
  make("install-script", "Install script runs a download", "A test package whose install script pipes a download to a shell.", installScript),
  make("typosquat", "Name one edit from express", "A test package named expresz, one letter away from express.", typosquat),
  make("archive-bomb", "Archive too big to finish", "A test package that grows past the size limits when it is unpacked.", archiveBomb),
  make("path-traversal", "Archive writes outside its folder", "A test package with an entry that escapes the package folder.", pathTraversal),
  make("allowed-scan", "express 5.2.1, scanned", "The real express package from the npm registry.", allowedScan),
  make("install-dry-run", "express 5.2.1, install dry run", "The install command without --execute: it shows the npm command and runs nothing.", installDryRun),
  make("install-executed", "express 5.2.1, installed", "A real install through the gate, into an empty project.", installExecuted),
];
