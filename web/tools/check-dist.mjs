// Checks the built site in dist/: every page carries the Content-Security-Policy, no script can
// parse HTML from a string, and nothing is loaded from another site. Run by `npm run build`, and with
// another folder, relative to this file, by `npm run build:dashboard`.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const dist = fileURLToPath(new URL(process.argv[2] ?? "../dist/", import.meta.url));
const CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; " +
  "connect-src 'self'; base-uri 'none'; form-action 'none'";
const ALLOWED_URLS = [/^https:\/\/github\.com\/spongebob2005\/BOOMSTACK/, /^http:\/\/www\.w3\.org\//, /^https:\/\/registry\.npmjs\.org\//];
const problems = [];

const files = (dir) =>
  readdirSync(dir, { withFileTypes: true }).flatMap((entry) =>
    entry.isDirectory() ? files(join(dir, entry.name)) : [join(dir, entry.name)],
  );

for (const file of files(dist)) {
  if (!/\.(html|js|css)$/.test(file)) continue;
  const source = readFileSync(file, "utf8");
  if (file.endsWith(".html") && !source.includes(`<meta http-equiv="Content-Security-Policy" content="${CSP}">`)) problems.push(`${file}: missing CSP`);
  if (file.endsWith(".html") && /<script(?![^>]*\bsrc=)[^>]*>/.test(source)) problems.push(`${file}: inline script`);
  if (file.endsWith(".js") && /dangerouslySetInnerHTML\s*:/.test(source)) problems.push(`${file}: dangerouslySetInnerHTML`);
  for (const [url] of source.matchAll(/https?:\/\/[^\s"'`)<>]+/g)) {
    if (!ALLOWED_URLS.some((allowed) => allowed.test(url)) && !/^https?:\/\/(localhost|127\.0\.0\.1)/.test(url)) {
      if (file.endsWith(".html") || /\b(src|href)=/.test(source.slice(Math.max(0, source.indexOf(url) - 12), source.indexOf(url)))) {
        problems.push(`${file}: loads ${url}`);
      }
    }
  }
}

if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log("check-dist: ok");
