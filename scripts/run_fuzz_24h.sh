#!/usr/bin/env bash
# run_fuzz_24h.sh - Long libFuzzer campaign over all 15 harnesses
# (decaps, ek, dk, roundtrip, diff-vs-liboqs  x  512/768/1024),
# built with ASan + UBSan.
#
# Usage:  bash scripts/run_fuzz_24h.sh [hours=24] [parallel jobs=nproc-1]
# Recommended (keeps running if the terminal tab is closed):
#   tmux new -s fuzz 'bash scripts/run_fuzz_24h.sh 24'
#   (detach: Ctrl-b then d;  re-attach: tmux attach -t fuzz)
#
# The repository is copied to ~/mlkem-fuzz first: fuzzing directly on a
# Windows drive (/mnt/c, /mnt/e) through WSL is many times slower.
# Results (summary.md, progress.md, logs, crash inputs) are written to
# results/fuzz-<timestamp>/ in the repository, so you can see them from
# Windows. The corpus is kept in ~/mlkem-fuzz/corpus and reused next run.
set -uo pipefail

HOURS="${1:-24}"
JOBS="${2:-$(( $(nproc) > 1 ? $(nproc) - 1 : 1 ))}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE="${MLKEM_CACHE:-$HOME/.cache/ml-kem-fips203}"
WORK="${MLKEM_FUZZ_WORK:-$HOME/mlkem-fuzz}"
STAMP="$(date +%Y%m%d-%H%M)"
RESULTS="$REPO/results/fuzz-$STAMP"
HARNESSES=()
for h in decaps ek dk roundtrip diff; do for p in 512 768 1024; do HARNESSES+=("${h}_$p"); done; done

for tool in clang cmake ninja rsync python3; do
  command -v "$tool" >/dev/null || { echo "missing '$tool': run scripts/setup_wsl.sh first"; exit 1; }
done
mkdir -p "$WORK" "$RESULTS/logs" "$RESULTS/crashes"

echo "==> Copying repository to $WORK/src"
rsync -a --delete --exclude 'build*' --exclude 'results' --exclude '.git' "$REPO/" "$WORK/src/"

echo "==> Building fuzzers (clang, ASan + UBSan)"
oqs_args=()
if [ -f "$CACHE/oqs/lib/liboqs.a" ] || [ -f "$CACHE/oqs/lib64/liboqs.a" ]; then
  oqs_args=(-DMLKEM_LIBOQS_DIR="$CACHE/oqs")
else
  echo "    liboqs not found in $CACHE/oqs: differential harnesses will be skipped"
  echo "    (run scripts/setup_wsl.sh first to include them)"
fi
cmake -S "$WORK/src" -B "$WORK/build" -G Ninja -DCMAKE_C_COMPILER=clang \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo -DMLKEM_BUILD_FUZZ=ON -DMLKEM_BUILD_TESTS=OFF \
  -DMLKEM_BUILD_BENCH=OFF -DMLKEM_SANITIZERS=address,undefined "${oqs_args[@]}" >/dev/null || exit 1
cmake --build "$WORK/build" >/dev/null || { echo "build failed"; exit 1; }

# drop harnesses that were not built (e.g. diff without liboqs)
avail=()
for h in "${HARNESSES[@]}"; do [ -x "$WORK/build/fuzz_$h" ] && avail+=("$h"); done
HARNESSES=("${avail[@]}")

echo "==> Seeding corpora from the NIST ACVP vectors"
python3 "$WORK/src/scripts/make_corpus.py" "$WORK/src/tests/acvp/vectors" "$WORK/seeds" >/dev/null
for h in "${HARNESSES[@]}"; do mkdir -p "$WORK/corpus/$h"; done

N=${#HARNESSES[@]}
PER=$(( HOURS * 3600 * JOBS / N ))
PER="${MLKEM_FUZZ_PER_HARNESS_SECONDS:-$PER}"  # override for quick tests
echo "==> $N harnesses, $JOBS in parallel, ${PER}s each (~$(( PER / 60 )) min); total $HOURS h wall clock"
cat >"$RESULTS/campaign.txt" <<EOF
start: $(date -Is)
hours: $HOURS
parallel jobs: $JOBS
seconds per harness: $PER
harnesses: ${HARNESSES[*]}
cpu: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //') ($(nproc) threads)
clang: $(clang --version | head -1)
sanitizers: address, undefined
EOF

run_one() {
  local h="$1"
  local seeds=()
  [ -d "$WORK/seeds/$h" ] && seeds=("$WORK/seeds/$h")
  "$WORK/build/fuzz_$h" -max_total_time="$PER" -print_final_stats=1 -timeout=20 \
    -rss_limit_mb=4096 -artifact_prefix="$RESULTS/crashes/$h-" \
    "$WORK/corpus/$h" "${seeds[@]}" >"$RESULTS/logs/$h.log" 2>&1
  echo "$?" >"$RESULTS/logs/$h.exit"
}
export -f run_one
export WORK RESULTS PER

summarize() { # $1 = title
  {
    echo "# Fuzzing campaign $STAMP - $1"
    echo
    sed 's/^/- /' "$RESULTS/campaign.txt"
    echo "- updated: $(date -Is)"
    echo
    echo "| Harness | Status | Executions | Exec/s | Corpus | Crashes |"
    echo "|---|---|---:|---:|---:|---:|"
    local total=0 h st runs eps corp cr
    for h in "${HARNESSES[@]}"; do
      local log="$RESULTS/logs/$h.log"
      runs=$(grep -oE 'stat::number_of_executed_units: [0-9]+' "$log" 2>/dev/null | grep -oE '[0-9]+$')
      [ -z "$runs" ] && runs=$(grep -oE '^#[0-9]+' "$log" 2>/dev/null | tail -1 | tr -d '#')
      eps=$(grep -oE 'exec/s: [0-9]+' "$log" 2>/dev/null | tail -1 | grep -oE '[0-9]+')
      corp=$(ls "$WORK/corpus/$h" 2>/dev/null | wc -l)
      cr=$(ls "$RESULTS/crashes" 2>/dev/null | grep -c "^$h-" || true)
      if [ -f "$RESULTS/logs/$h.exit" ]; then
        st=$([ "$(cat "$RESULTS/logs/$h.exit")" = 0 ] && echo done || echo "STOPPED (crash?)")
      elif [ -f "$log" ]; then st=running; else st=queued; fi
      total=$(( total + ${runs:-0} ))
      echo "| $h | $st | ${runs:-0} | ${eps:-} | $corp | $cr |"
    done
    echo
    echo "Total executions: $total"
    echo
    echo "Crash inputs (if any) are in crashes/. Reproduce one with:"
    echo "\`$WORK/build/fuzz_<harness> crashes/<file>\`"
  } >"$RESULTS/$2"
}

# progress snapshot every 30 minutes
( trap 'kill $SLEEP_PID 2>/dev/null; exit 0' TERM
  while :; do
    sleep 1800 & SLEEP_PID=$!
    wait $SLEEP_PID
    summarize "in progress" progress.md
  done ) >/dev/null 2>&1 &
PROGRESS_PID=$!
trap 'kill $PROGRESS_PID 2>/dev/null' EXIT

START=$(date +%s)
printf '%s\n' "${HARNESSES[@]}" | xargs -P "$JOBS" -I{} bash -c 'run_one "$@"' _ {}
END=$(date +%s)

echo "end: $(date -Is)" >>"$RESULTS/campaign.txt"
echo "wall clock: $(( (END - START) / 3600 ))h $(( (END - START) % 3600 / 60 ))m" >>"$RESULTS/campaign.txt"
echo "cpu-hours (harness-seconds / 3600): $(( N * PER / 3600 ))" >>"$RESULTS/campaign.txt"
summarize "finished" summary.md
rm -f "$RESULTS/progress.md"
echo
cat "$RESULTS/summary.md"
echo
echo "Results: $RESULTS"

# non-zero exit if any harness stopped early (crash, leak, timeout, OOM)
bad=0
for h in "${HARNESSES[@]}"; do
  [ "$(cat "$RESULTS/logs/$h.exit" 2>/dev/null)" = 0 ] || { echo "harness $h stopped early: see logs/$h.log"; bad=1; }
done
exit $bad
