#!/usr/bin/env bash
# Record every fixture on both architectures into testdata/runs/ (the runs
# the findings and report tests replay), rebuild the reports from them, and
# compare each report's finding ids and completeness with the last commit.
# For a change to the kernel, the images, the base setup or the trace:
# review `git diff testdata/runs` before committing.
#
#   nix develop -c tools/record-matrix.sh [FIXTURE...]
#
# docker runs get.docker.com as it is today (fetched here, trusted). k3s
# is not re-recorded here: get.k3s.io takes minutes and leaves its
# recordings alone.
set -u
cd "$(dirname "$0")/.." || exit
FIXTURES=("$@")
[ ${#FIXTURES[@]} -gt 0 ] || FIXTURES=(sketchy tamper hide evasion reach symlinks flush kernel disguise stop pids x86 busy secrets docker)
RUNS=testdata/runs
LOGS=$(mktemp -d "${TMPDIR:-/tmp}/record-matrix.XXXX")

for f in "${FIXTURES[@]}"; do
  [ "$f" != docker ] || [ -f "$LOGS/get-docker.sh" ] || curl -fsSL https://get.docker.com -o "$LOGS/get-docker.sh"
done
for arch in arm64 x86_64; do
  for f in "${FIXTURES[@]}"; do
    script=testdata/fixtures/$f.sh grace=1
    [ "$f" != docker ] || { script=$LOGS/get-docker.sh; grace=10; }
    [ "$f" != busy ] || grace=3 # long enough to see it busy
    start=$(date +%s)
    UNPIPE_TIMING=1 node packages/dev/src/cli.ts -q --arch "$arch" --grace "$grace" \
      --record "$RUNS/$f.$arch.run.gz" "$script" 2>"$LOGS/$f.$arch.err" >/dev/null || true
    printf '%-10s %-7s %4ss  %s\n' "$f" "$arch" "$(($(date +%s) - start))" "$(grep '^timings' "$LOGS/$f.$arch.err")"
  done
done

echo "--- findings tests"
node --test packages/dev/test/findings.test.ts 2>&1 | grep -E "ℹ (pass|fail)|✖|not ok" | head -40
echo "--- reports: finding ids and completeness, last commit → now"
UPDATE=1 node --test packages/dev/test/report.test.ts >/dev/null 2>&1
ids='[.findings[].id] | sort | join(",")'
for r in "$RUNS"/*.report.json; do
  old=$(git show "HEAD:$r" 2>/dev/null) || { echo "new   $r"; continue; }
  a=$(jq -r "$ids" <<<"$old") b=$(jq -r "$ids" "$r")
  ca=$(jq -r .run.integrity.complete <<<"$old") cb=$(jq -r .run.integrity.complete "$r")
  if [ "$a" = "$b" ] && [ "$ca" = "$cb" ]; then
    echo "same  $(basename "$r")"
  else
    echo "DIFF  $(basename "$r") (complete $ca → $cb)"
    diff <(tr , '\n' <<<"$a") <(tr , '\n' <<<"$b") | grep '^[<>]'
    jq -r '.run.integrity.problems[]?' "$r"
  fi
done
echo "logs: $LOGS"
