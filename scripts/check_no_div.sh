#!/usr/bin/env bash
# check_no_div.sh - Fail if the compiled library contains division
# instructions in any function that may handle secret data
# (KyberSlash-style variable-latency operations).
#
# Valgrind cannot see variable-time instructions, so we inspect the machine
# code directly. x86-64: div/idiv. AArch64: udiv/sdiv.
#
# Allowlist (reviewed, operands are public):
#   sha3_keccakf  - third-party tiny_sha3 computes loop indices (i + 1) % 5;
#                   gcc -Os keeps this as idiv instead of a multiply. The
#                   dividend is the loop counter 0..4, never secret data.
#
# Usage: scripts/check_no_div.sh <path to libmlkem.a>
set -euo pipefail

lib="${1:?usage: $0 <libmlkem.a>}"
ALLOW="sha3_keccakf"

if ! command -v objdump >/dev/null; then
  echo "objdump not found (install binutils)" >&2
  exit 2
fi

# 2>/dev/null: older binutils print harmless warnings about DWARF 5 debug info
found=$(objdump -d --no-show-raw-insn "$lib" 2>/dev/null | awk -v allow="$ALLOW" '
  /^[0-9a-f]+ <.*>:$/ { fn = $2; gsub(/[<>:]/, "", fn) }
  /^ +[0-9a-f]+:[ \t]+(i?div[bwlq]?|[us]div)[ \t]/ {
    status = (index(" " allow " ", " " fn " ") > 0) ? "allowed" : "FORBIDDEN"
    print status "\t" fn "\t" $0
  }')

if [ -n "$found" ]; then
  echo "division instructions in $lib:"
  echo "$found" | sed 's/^/  /'
fi
if echo "$found" | grep -q '^FORBIDDEN'; then
  echo "FAIL: division in a non-allowlisted function"
  exit 1
fi
echo "OK: no division instructions outside the reviewed allowlist ($ALLOW)"
