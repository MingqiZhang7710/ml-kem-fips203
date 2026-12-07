#!/usr/bin/env bash
# run_afl.sh - Optional AFL++ run on one harness (default: decaps_768).
# The libFuzzer harnesses are reused unchanged: afl-clang-fast links
# LLVMFuzzerTestOneInput against AFL++'s driver when given -fsanitize=fuzzer.
#
# Usage: bash scripts/run_afl.sh [harness=decaps_768] [minutes=60]
set -euo pipefail

H="${1:-decaps_768}"
MIN="${2:-60}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${MLKEM_FUZZ_WORK:-$HOME/mlkem-fuzz}"
OUT="$REPO/results/afl-$H-$(date +%Y%m%d-%H%M)"

command -v afl-clang-fast >/dev/null || { echo "afl-clang-fast not found (sudo apt install afl++)"; exit 1; }

mkdir -p "$WORK"
rsync -a --delete --exclude 'build*' --exclude 'results' --exclude '.git' "$REPO/" "$WORK/src/"
export AFL_USE_ASAN=1 AFL_USE_UBSAN=1
cmake -S "$WORK/src" -B "$WORK/build-afl" -G Ninja -DCMAKE_C_COMPILER=afl-clang-fast \
  -DMLKEM_BUILD_FUZZ=ON -DMLKEM_BUILD_TESTS=OFF -DMLKEM_BUILD_BENCH=OFF >/dev/null
cmake --build "$WORK/build-afl" --target "fuzz_$H" >/dev/null

python3 "$WORK/src/scripts/make_corpus.py" "$WORK/src/tests/acvp/vectors" "$WORK/seeds" >/dev/null
mkdir -p "$OUT"
# afl-fuzz needs this on most systems
export AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
afl-fuzz -i "$WORK/seeds/$H" -o "$WORK/afl-out-$H" -V $(( MIN * 60 )) -- "$WORK/build-afl/fuzz_$H" || true
cp "$WORK/afl-out-$H/default/fuzzer_stats" "$OUT/" 2>/dev/null || true
cp -r "$WORK/afl-out-$H/default/crashes" "$OUT/" 2>/dev/null || true
echo "AFL++ stats and crashes copied to $OUT"
