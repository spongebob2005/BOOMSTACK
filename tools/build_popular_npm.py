"""Regenerate src/boomstack/data/popular_npm.txt, the names the typosquat check compares against.

Method: a hand-curated seed of widely used npm packages (frameworks, build tools, common
utilities and their frequent dependencies), plus popular packages whose names sit close to a
seed name, is checked against npm's public downloads API
(https://api.npmjs.org/downloads/point/last-month/...). Names below the download threshold are
dropped, and the rest are written sorted by downloads, with the date and threshold in the header,
so the list is reproducible and citable. BoomStack never fetches this list at scan time.

Usage (needs network; run from the repository root)::

    python tools/build_popular_npm.py
"""

from __future__ import annotations

import datetime as dt
import json
import sys
import time
import urllib.parse
from pathlib import Path

import requests

OUTPUT = Path(__file__).resolve().parents[1] / "src" / "boomstack" / "data" / "popular_npm.txt"
API = "https://api.npmjs.org/downloads/point/last-month/"
MIN_MONTHLY_DOWNLOADS = 1_000_000
BULK_LIMIT = 128  # the API's limit for one bulk query (unscoped names only)
RATE_LIMIT_RETRIES = 4

SEED = """
express react react-dom vue angular @angular/core svelte next nuxt preact jquery lodash
lodash-es underscore ramda moment dayjs date-fns luxon axios node-fetch got request superagent
undici ws socket.io socket.io-client chalk commander yargs minimist inquirer ora debug dotenv
cross-env rimraf mkdirp glob minimatch fs-extra graceful-fs chokidar uuid nanoid classnames
clsx prop-types redux react-redux @reduxjs/toolkit mobx zustand rxjs immer immutable typescript
@types/node @types/react ts-node tslib babel-core @babel/core @babel/preset-env
@babel/runtime @babel/parser @babel/traverse @babel/types webpack webpack-cli
webpack-dev-server rollup vite esbuild parcel terser uglify-js eslint prettier jest mocha chai
sinon jasmine karma vitest cypress puppeteer playwright @playwright/test supertest nodemon pm2
forever concurrently husky lint-staged semver colors body-parser cookie-parser cors helmet
morgan multer compression express-session passport jsonwebtoken bcrypt bcryptjs mongoose
mongodb mysql mysql2 pg sequelize typeorm prisma @prisma/client redis ioredis knex sqlite3
graphql apollo-server @apollo/client koa hapi fastify nest @nestjs/core @nestjs/common
handlebars ejs pug mustache marked markdown-it highlight.js sass node-sass less postcss
autoprefixer tailwindcss bootstrap styled-components @emotion/react @mui/material antd
three d3 chart.js echarts leaflet core-js regenerator-runtime whatwg-fetch es6-promise
bluebird async q co qs query-string querystring url path-browserify buffer events util
stream-browserify process readable-stream through2 safe-buffer inherits string_decoder
iconv-lite mime mime-types mime-db content-type accepts negotiator on-finished statuses
http-errors depd setprototypeof toidentifier ms escape-html etag fresh range-parser
send serve-static finalhandler encodeurl merge-descriptors cookie cookie-signature vary
raw-body bytes type-is ee-first unpipe destroy parseurl proxy-addr ipaddr.js forwarded
path-to-regexp methods array-flatten utils-merge content-disposition xtend object-assign
yallist lru-cache signal-exit which isexe cross-spawn execa shebang-command shebang-regex
path-key npm-run-path strip-ansi ansi-regex ansi-styles supports-color has-flag color-convert
color-name wrap-ansi string-width emoji-regex is-fullwidth-code-point strip-json-comments
js-yaml yaml argparse esprima acorn acorn-walk estraverse esutils source-map
source-map-support convert-source-map json5 resolve picomatch micromatch braces fill-range
to-regex-range is-number is-glob is-extglob glob-parent fast-glob globby slash ignore
p-limit p-locate locate-path find-up path-exists pkg-dir make-dir tmp os-tmpdir once wrappy
inflight fs.realpath brace-expansion balanced-match concat-map ajv fast-deep-equal
json-schema-traverse uri-js punycode tough-cookie form-data combined-stream delayed-stream
asynckit follow-redirects proxy-from-env http-proxy-agent https-proxy-agent agent-base
socks socks-proxy-agent tar archiver unzipper adm-zip jszip yauzl zip-stream node-gyp
nan bindings prebuild-install node-addon-api sharp canvas jimp xml2js cheerio jsdom
htmlparser2 parse5 entities domhandler domutils css-select validator joi yup zod
class-validator ajv-formats winston pino bunyan log4js loglevel npmlog progress cli-progress
boxen figlet listr2 enquirer prompts kleur picocolors colorette nanocolors tsx eslint-plugin-react
eslint-plugin-import @typescript-eslint/parser @typescript-eslint/eslint-plugin
eslint-config-prettier eslint-plugin-prettier stylelint openai @anthropic-ai/sdk
aws-sdk @aws-sdk/client-s3 firebase firebase-admin stripe twilio nodemailer
google-auth-library googleapis electron react-native expo react-router react-router-dom
@tanstack/react-query swr formik react-hook-form framer-motion gsap socket.io-parser
""".split()  # noqa: SIM905 - a word list is easier to review than quoted strings

# Widely used packages whose names are within the typosquat check's reach of a name above
# (safer-buffer is one edit from safe-buffer, color from colors). Unlisted, each was reported as a
# look-alike, and some got Warn. They were found by running the check over the package names in
# real dependency trees and keeping those the downloads API puts over the threshold, repeated
# until no new ones appeared (each added name can sit close to others, as bson does to json).
NEIGHBOURS = """
is-stream safer-buffer gaxios extend is-promise object.assign color recharts dir-glob asap
synckit pend through commondir buffers colord uid jsprim tsutils sockjs utila ext
@aws-sdk/client-ssm cookies arr-flatten babel-runtime mquery aws-cdk parse-url yazl babel-types
jsdoc listr json3 tslint map-limit prompt uid-number uglify-es json brace sqlite cookie-es jsbn
bson isstream map-visit p-is-promise cjson fstream streamx
""".split()  # noqa: SIM905


def _get(url: str) -> requests.Response:
    """GET with a bounded wait on rate limiting.

    Any other failure stops the run: a name silently missing from the list would itself be
    reported as a look-alike of its neighbours, so a partial list is worse than none.
    """
    for attempt in range(RATE_LIMIT_RETRIES + 1):
        response = requests.get(url, timeout=30)
        if response.status_code != 429 or attempt == RATE_LIMIT_RETRIES:
            break
        retry_after = response.headers.get("Retry-After", "")
        time.sleep(min(int(retry_after), 60) if retry_after.isdigit() else 2 ** (attempt + 1))
    return response


def downloads(names: list[str]) -> dict[str, int]:
    found: dict[str, int] = {}
    unscoped = [n for n in names if not n.startswith("@")]
    for start in range(0, len(unscoped), BULK_LIMIT):
        batch = unscoped[start : start + BULK_LIMIT]
        response = _get(API + ",".join(batch))
        response.raise_for_status()
        for name, entry in json.loads(response.text).items():
            if isinstance(entry, dict) and isinstance(entry.get("downloads"), int):
                found[name] = entry["downloads"]
    for name in (n for n in names if n.startswith("@")):
        response = _get(API + urllib.parse.quote(name, safe="@"))
        if response.status_code == 404:  # no such package: dropped like a name below the threshold
            continue
        response.raise_for_status()
        entry = json.loads(response.text)
        if isinstance(entry.get("downloads"), int):
            found[name] = entry["downloads"]
    return found


def main() -> int:
    names = sorted(set(SEED) | set(NEIGHBOURS))
    counts = downloads(names)
    kept = sorted(
        (n for n in names if counts.get(n, 0) >= MIN_MONTHLY_DOWNLOADS),
        key=lambda n: (-counts[n], n),
    )
    today = dt.datetime.now(dt.UTC).date().isoformat()
    header = [
        "# Popular npm package names for the typosquat check, most downloaded first.",
        f"# Generated {today} by tools/build_popular_npm.py from a curated seed of {len(names)}",
        f"# names; kept: {len(kept)} with at least {MIN_MONTHLY_DOWNLOADS:,} downloads in the last",
        "# month according to https://api.npmjs.org/downloads/point/last-month/.",
        "# Edit the seed in the tool and regenerate; do not edit by hand.",
    ]
    OUTPUT.write_text("\n".join(header + kept) + "\n", encoding="utf-8")
    dropped = sorted(set(names) - set(kept))
    print(f"wrote {len(kept)} names to {OUTPUT}", file=sys.stderr)
    print(f"dropped (below threshold or unknown): {', '.join(dropped)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
