#!/usr/bin/env bash
# run_all_tests.sh - Run every check in this repository and write a
# Markdown summary (plus full logs) to results/test-<timestamp>/.
#
#   1. Unit + KEM tests, NIST ACVP vectors, liboqs differential test
#      (gcc and clang, Release)
#   2. Sanitizers: ASan+UBSan (gcc, clang), MSan (clang)
#   3. Constant time: Valgrind (gcc/clang x -O2/-O3/-Os), no-division scan
#   4. dudect: Decaps valid-vs-random, valid-vs-flip, plus a leaky control
#   5. Benchmark vs liboqs (AVX2 build and portable build)
#
# Usage: bash scripts/run_all_tests.sh [--quick]
#   --quick   shorter dudect runs (for a fast sanity check)
#
# Build directories live in ~/.cache/ml-kem-fips203/build (fast Linux
# filesystem); only results are written back into the repository.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE="${MLKEM_CACHE:-$HOME/.cache/ml-kem-fips203}"
BUILD="$CACHE/build"
OQS="$CACHE/oqs"
OQS_PORTABLE="$CACHE/oqs-portable"
STAMP="$(date +%Y%m%d-%H%M)"
OUT="$REPO/results/test-$STAMP"
QUICK="${1:-}"
mkdir -p "$OUT" "$BUILD"

if [ "$QUICK" = "--quick" ]; then DUDECT_S=(30 20 15); else DUDECT_S=(300 120 30); fi

declare -a ROWS
pass=0; fail=0
record() { # name status detail
  ROWS+=("| $1 | $2 | $3 |")
  if [ "$2" = "PASS" ]; then pass=$((pass+1)); else fail=$((fail+1)); fi
  printf '%-50s %s\n' "$1" "$2"
}

configure_build() { # dir cc buildtype [extra cmake args...]
  local dir="$1" cc="$2" bt="$3"; shift 3
  cmake -S "$REPO" -B "$dir" -G Ninja -DCMAKE_C_COMPILER="$cc" -DCMAKE_BUILD_TYPE="$bt" "$@" \
    >"$dir.configure.log" 2>&1 && cmake --build "$dir" >"$dir.build.log" 2>&1
}

oqs_args=()
[ -f "$OQS/lib/liboqs.a" ] || [ -f "$OQS/lib64/liboqs.a" ] && oqs_args=(-DMLKEM_LIBOQS_DIR="$OQS")
[ ${#oqs_args[@]} -eq 0 ] && echo "note: liboqs not found in $OQS (run scripts/setup_wsl.sh); differential tests skipped"

echo "== 1. Functional tests"
for cc in gcc clang; do
  d="$BUILD/$cc-release"
  if configure_build "$d" "$cc" Release "${oqs_args[@]}"; then
    (cd "$d" && ctest --output-on-failure) >"$OUT/ctest-$cc.log" 2>&1 \
      && record "ctest ($cc, Release)" PASS "$(grep -oE '[0-9]+% tests passed.*' "$OUT/ctest-$cc.log" | head -1)" \
      || record "ctest ($cc, Release)" FAIL "see ctest-$cc.log"
  else
    record "build ($cc, Release)" FAIL "see $d.build.log"
  fi
done
# ACVP table for the README
"$BUILD/gcc-release/acvp_cli" </dev/null >/dev/null 2>&1 && \
  python3 "$REPO/tests/acvp/run_acvp.py" --cli "$BUILD/gcc-release/acvp_cli" \
    --vectors "$REPO/tests/acvp/vectors" >"$OUT/acvp.txt" 2>&1
if [ -x "$BUILD/gcc-release/test_diff_liboqs" ]; then
  "$BUILD/gcc-release/test_diff_liboqs" 20000 >"$OUT/diff_liboqs.txt" 2>&1 \
    && record "differential vs liboqs (20000 seeds x 3)" PASS "0 mismatches" \
    || record "differential vs liboqs (20000 seeds x 3)" FAIL "see diff_liboqs.txt"
fi

echo "== 2. Sanitizers"
for cfg in "clang address,undefined" "gcc address,undefined" "clang memory"; do
  set -- $cfg; cc=$1; san=$2
  d="$BUILD/$cc-${san//,/-}"
  extra=("${oqs_args[@]}")
  [ "$san" = "memory" ] && extra=()   # liboqs is not MSan-instrumented
  if configure_build "$d" "$cc" RelWithDebInfo -DMLKEM_SANITIZERS="$san" -DMLKEM_BUILD_BENCH=OFF "${extra[@]}"; then
    (cd "$d" && ctest --output-on-failure) >"$OUT/san-$cc-${san//,/-}.log" 2>&1 \
      && record "sanitizer $san ($cc)" PASS "unit, kem, acvp${extra:+, diff}" \
      || record "sanitizer $san ($cc)" FAIL "see san-$cc-${san//,/-}.log"
  else
    record "sanitizer $san ($cc) build" FAIL "see $d.build.log"
  fi
done

echo "== 3. Constant time (Valgrind) and no-division scan"
for cc in gcc clang; do
  for opt in -O2 -O3 -Os; do
    d="$BUILD/ct-$cc$opt"
    if configure_build "$d" "$cc" None -DCMAKE_C_FLAGS="$opt -g" -DMLKEM_BUILD_CT=ON \
         -DMLKEM_BUILD_TESTS=OFF -DMLKEM_BUILD_BENCH=OFF; then
      valgrind --error-exitcode=1 --track-origins=yes "$d/ct_valgrind" >"$OUT/valgrind-$cc$opt.log" 2>&1 \
        && record "valgrind constant-time ($cc $opt)" PASS "no secret-dependent branch/index" \
        || record "valgrind constant-time ($cc $opt)" FAIL "see valgrind-$cc$opt.log"
      bash "$REPO/scripts/check_no_div.sh" "$d/libmlkem.a" >"$OUT/nodiv-$cc$opt.log" 2>&1 \
        && record "no division instructions ($cc $opt)" PASS "objdump scan" \
        || record "no division instructions ($cc $opt)" FAIL "see nodiv-$cc$opt.log"
    else
      record "ct build ($cc $opt)" FAIL "see $d.build.log"
    fi
  done
done

echo "== 4. dudect (timing t-test)"
dd="$BUILD/ct-gcc-O2/dudect_decaps"
if [ -x "$dd" ]; then
  "$dd" "${DUDECT_S[0]}" valid-vs-random >"$OUT/dudect-valid-vs-random.txt" 2>&1 \
    && record "dudect Decaps valid-vs-random (${DUDECT_S[0]}s)" PASS "$(grep 'max t' "$OUT/dudect-valid-vs-random.txt" | tail -1 | grep -oE 'max t: *[+-][0-9.]+')" \
    || record "dudect Decaps valid-vs-random (${DUDECT_S[0]}s)" FAIL "see dudect-valid-vs-random.txt"
  "$dd" "${DUDECT_S[1]}" valid-vs-flip >"$OUT/dudect-valid-vs-flip.txt" 2>&1 \
    && record "dudect Decaps valid-vs-flip (${DUDECT_S[1]}s)" PASS "$(grep 'max t' "$OUT/dudect-valid-vs-flip.txt" | tail -1 | grep -oE 'max t: *[+-][0-9.]+')" \
    || record "dudect Decaps valid-vs-flip (${DUDECT_S[1]}s)" FAIL "see dudect-valid-vs-flip.txt"
  # The control is SUPPOSED to be detected (exit 1).
  if "$dd" "${DUDECT_S[2]}" leaky-control >"$OUT/dudect-leaky-control.txt" 2>&1; then
    record "dudect detects leaky control (${DUDECT_S[2]}s)" FAIL "control leak not detected (noisy machine?)"
  else
    record "dudect detects leaky control (${DUDECT_S[2]}s)" PASS "$(grep 'max t' "$OUT/dudect-leaky-control.txt" | tail -1 | grep -oE 'max t: *[+-][0-9.]+')"
  fi
fi

echo "== 5. Benchmark"
{
  echo "### vs liboqs (default build, AVX2 where available)"
  "$BUILD/gcc-release/bench" 5000
  if [ -f "$OQS_PORTABLE/lib/liboqs.a" ] || [ -f "$OQS_PORTABLE/lib64/liboqs.a" ]; then
    d="$BUILD/gcc-release-oqs-portable"
    configure_build "$d" gcc Release -DMLKEM_LIBOQS_DIR="$OQS_PORTABLE" -DMLKEM_BUILD_TESTS=OFF \
      && { echo; echo "### vs liboqs (portable C build, no AVX2)"; "$d/bench" 5000; }
  fi
} >"$OUT/bench.md" 2>&1

{
  echo "# Test summary ($STAMP)"
  echo
  echo "- Host: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'), $(nproc) threads"
  echo "- OS: $(. /etc/os-release && echo "$PRETTY_NAME"), kernel $(uname -r)"
  echo "- Compilers: $(gcc --version | head -1); $(clang --version | head -1)"
  echo "- Commit: $(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo n/a)"
  echo
  echo "**$pass passed, $fail failed**"
  echo
  echo "| Check | Result | Detail |"
  echo "|---|---|---|"
  printf '%s\n' "${ROWS[@]}"
  echo
  echo "## NIST ACVP"
  echo '```'
  cat "$OUT/acvp.txt" 2>/dev/null | tail -18
  echo '```'
  echo
  echo "## Benchmark"
  cat "$OUT/bench.md"
} >"$OUT/summary.md"

echo
echo "Summary: $OUT/summary.md   ($pass passed, $fail failed)"
[ "$fail" -eq 0 ]
