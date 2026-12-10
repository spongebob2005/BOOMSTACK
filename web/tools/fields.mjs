// Writes tools/fields.json: every key path found in the example reports, arrays written as "[]"
// and the open-ended maps (features.values, risk.family_scores) collapsed to their own path. The viewer must show every one of them.
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const samples = fileURLToPath(new URL("../src/samples/", import.meta.url));
const paths = new Set();

function walk(value, path) {
  if (path) paths.add(path);
  if (path === "features.values" || path === "risk.family_scores") return;
  if (Array.isArray(value)) {
    for (const item of value) walk(item, `${path}[]`);
  } else if (value && typeof value === "object") {
    for (const [key, child] of Object.entries(value)) walk(child, path ? `${path}.${key}` : key);
  }
}

for (const file of readdirSync(samples).filter((name) => name.endsWith(".json"))) {
  walk(JSON.parse(readFileSync(samples + file, "utf8")), "");
}
const out = fileURLToPath(new URL("fields.json", import.meta.url));
writeFileSync(out, JSON.stringify([...paths].sort(), null, 1) + "\n");
console.log(`${paths.size} field paths`);
