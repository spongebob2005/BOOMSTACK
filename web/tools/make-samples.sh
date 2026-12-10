#!/usr/bin/env bash
# Regenerates the example reports in web/src/samples/ from the code in this repository.
# Every file is unedited `--json-out` output. Run from anywhere:  web/tools/make-samples.sh
#
# Needs: the project installed in .venv (python -m pip install -e ".[dev]"), npm, and network
# access to registry.npmjs.org. The last command really installs express@5.2.1 into a throwaway
# project folder, and every run appends a line to ~/.boomstack/events.log, as any use does.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out="$repo/web/src/samples"
# A venv keeps its programs in bin/ on Linux and macOS and in Scripts/ on Windows (Git Bash).
bin="$repo/.venv/bin"
[ -d "$bin" ] || bin="$repo/.venv/Scripts"
boomstack="$bin/boomstack"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"

# Harmless handmade test packages; their "malicious" scripts only print text and never run.
# The fixture builder is imported from the repository root, which is not installed in the venv.
cd "$repo"
"$bin/python" -m tests.fixtures.build_fixtures --out "$work/fixtures" \
  expresz bs-fixture-install-remote bs-fixture-bomb bs-fixture-traversal >/dev/null

# A Warn exits 3 and a Block exits 4: those are results, not failures.
run() {
  local name="$1"
  shift
  "$boomstack" "$@" --no-color --json-out "$out/$name.json" >/dev/null || true
  test -s "$out/$name.json" || { echo "no report written for $name" >&2; exit 1; }
}

cd "$work"
run allowed-scan scan express@5.2.1
run typosquat scan ./fixtures/expresz-1.0.0.tgz
run install-script scan ./fixtures/bs-fixture-install-remote-1.0.0.tgz
run archive-bomb scan ./fixtures/bs-fixture-bomb-1.0.0.tgz
run path-traversal scan ./fixtures/bs-fixture-traversal-1.0.0.tgz

mkdir "$work/project"
cd "$work/project"
npm init -y >/dev/null
run install-dry-run install npm express@5.2.1
run install-executed install npm express@5.2.1 --execute

echo "wrote 7 reports to $out"
