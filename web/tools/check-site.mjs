// Checks the static site in web/ without a browser or any dependency.
//
//   node web/tools/check-site.mjs
//
// It fails (exit code 1) and lists every problem when:
// - a page is missing, or its Content-Security-Policy differs from the one every page must carry;
// - a relative link or source points at a file, or a #fragment at an id, that does not exist;
// - a page has a style attribute or an inline script (the CSP would block them);
// - a script uses an HTML-parsing API (report text must only ever become text nodes);
// - a page talks about anything that is not built (the site describes the project as it is today).
//
// It also writes tools/fields.json: every field path in the sample reports, which the viewer must
// show (checked in a browser, see tools/viewer-check.js) and format.html must describe.

import { readFileSync, writeFileSync, existsSync, readdirSync, statSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const WEB = resolve(dirname(fileURLToPath(import.meta.url)), "..");
export const PAGES = ["index", "start", "commands", "policy", "report", "format"];
export const CSP =
  "default-src 'none'; script-src 'self' file:; style-src 'self' file: https://fonts.googleapis.com; " +
  "font-src https://fonts.gstatic.com; img-src 'self' file:; base-uri 'none'; form-action 'none'";
const HTML_APIS = ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"];
const NOT_BUILT = ["Product vision", "Planned", "11 December", "Shadow AI", "roadmap", "Roadmap"];

const problems = [];
const fail = (message) => problems.push(message);

const read = (path) => readFileSync(path, "utf8");
const idsIn = (html) => new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]));
const textOf = (html) =>
  html
    .replace(/<script[\s\S]*?<\/script>/g, " ")
    .replace(/<style[\s\S]*?<\/style>/g, " ")
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<[^>]+>/g, " ");

function walk(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? walk(path) : [path];
  });
}

function checkPage(name) {
  const path = join(WEB, `${name}.html`);
  if (!existsSync(path)) {
    fail(`${name}.html is missing`);
    return;
  }
  const html = read(path);
  const csp = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]*)"/);
  if (!csp) fail(`${name}.html has no Content-Security-Policy`);
  else if (csp[1] !== CSP) fail(`${name}.html has a different Content-Security-Policy`);

  if (/\sstyle="/.test(html)) fail(`${name}.html has a style attribute`);
  for (const m of html.matchAll(/<script([^>]*)>([\s\S]*?)<\/script>/g)) {
    if (m[2].trim()) fail(`${name}.html has an inline script`);
    if (!/\ssrc="/.test(m[1])) fail(`${name}.html has a script without src`);
  }
  const text = textOf(html);
  for (const word of NOT_BUILT) if (text.includes(word)) fail(`${name}.html mentions "${word}"`);

  for (const m of html.matchAll(/\s(?:href|src)="([^"]+)"/g)) {
    const target = m[1];
    if (/^(https?:|mailto:)/.test(target)) continue;
    const [file, fragment] = target.split("#");
    const targetPath = file ? join(WEB, file) : path;
    if (file && !existsSync(targetPath)) {
      fail(`${name}.html links to missing ${file}`);
      continue;
    }
    if (fragment && targetPath.endsWith(".html") && !idsIn(read(targetPath)).has(fragment)) {
      fail(`${name}.html links to #${fragment}, which ${relative(WEB, targetPath)} does not have`);
    }
  }
}

function checkScripts() {
  for (const path of walk(WEB)) {
    if (!path.endsWith(".js") || path.includes(`${join(WEB, "vendor")}`)) continue;
    const source = read(path);
    for (const api of HTML_APIS) {
      if (source.includes(api)) fail(`${relative(WEB, path)} uses ${api}`);
    }
  }
}

// Every key path in the sample reports. Arrays collapse to [], and maps whose keys are data rather
// than field names (feature values, family scores) stop at the map itself.
const MAPS = new Set(["features.values", "risk.family_scores"]);

export function fieldsInSamples() {
  const sandbox = { window: {} };
  runInNewContext(read(join(WEB, "reports.js")), sandbox);
  const paths = new Set();
  const visit = (value, path) => {
    if (path) paths.add(path);
    if (MAPS.has(path)) return;
    if (Array.isArray(value)) value.forEach((item) => visit(item, `${path}[]`));
    else if (value && typeof value === "object") {
      for (const [key, child] of Object.entries(value)) visit(child, path ? `${path}.${key}` : key);
    }
  };
  for (const sample of sandbox.window.BOOMSTACK_SAMPLES) visit(sample.report, "");
  return [...paths].sort();
}

PAGES.forEach(checkPage);
writeFileSync(join(WEB, "tools", "fields.json"), `${JSON.stringify(fieldsInSamples(), null, 1)}\n`);
checkScripts();

if (problems.length) {
  console.error(problems.map((p) => `FAIL ${p}`).join("\n"));
  process.exit(1);
}
console.log(`ok: ${PAGES.length} pages`);
