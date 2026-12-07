#!/usr/bin/env bash
# setup_wsl.sh - One-time setup of the toolchain on Ubuntu 22.04 / 24.04
# (WSL2 or native). Installs compilers, sanitizers, libFuzzer, AFL++,
# Valgrind and builds liboqs (reference implementation) into
# ~/.cache/ml-kem-fips203/.
#
# Usage:  bash scripts/setup_wsl.sh
# You will be asked for your sudo password once (apt-get install).
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE="${MLKEM_CACHE:-$HOME/.cache/ml-kem-fips203}"

say() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
ok()  { printf '\033[1;32m  ok\033[0m  %s\n' "$*"; }
warn(){ printf '\033[1;33m  !!\033[0m  %s\n' "$*"; }

say "Installing packages (sudo)"
sudo apt-get update -q
sudo apt-get install -y -q \
  build-essential gcc clang llvm lld cmake ninja-build git python3 \
  valgrind binutils pkg-config rsync tmux
# AFL++ is optional (libFuzzer is the main engine)
if sudo apt-get install -y -q afl++ >/dev/null 2>&1; then ok "AFL++ installed"; else warn "AFL++ not available from apt; skipping (optional)"; fi

say "Checking that clang can build libFuzzer + sanitizer binaries"
tmp="$(mktemp -d)"
cat > "$tmp/f.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { (void)d; (void)n; return 0; }
EOF
if ! clang -fsanitize=fuzzer,address,undefined "$tmp/f.c" -o "$tmp/f" 2>/dev/null; then
  warn "libFuzzer/ASan runtime missing; installing compiler-rt packages"
  ver="$(clang --version | grep -oE 'version [0-9]+' | grep -oE '[0-9]+')"
  sudo apt-get install -y -q "libclang-rt-${ver}-dev" 2>/dev/null || \
  sudo apt-get install -y -q "libfuzzer-${ver}-dev" "libclang-common-${ver}-dev"
  clang -fsanitize=fuzzer,address,undefined "$tmp/f.c" -o "$tmp/f"
fi
"$tmp/f" -runs=10 >/dev/null 2>&1 && ok "libFuzzer + ASan + UBSan work"
if clang -fsanitize=memory "$tmp/f.c" -fsanitize=fuzzer -o "$tmp/m" 2>/dev/null; then ok "MSan works"; else warn "MSan not available"; fi
rm -rf "$tmp"

say "Building liboqs (reference for differential testing) into $CACHE"
bash "$REPO/scripts/build_liboqs.sh" "$CACHE/oqs"
bash "$REPO/scripts/build_liboqs.sh" "$CACHE/oqs-portable" --portable

say "Versions"
gcc --version | head -1
clang --version | head -1
cmake --version | head -1
valgrind --version
command -v afl-fuzz >/dev/null && echo "afl-fuzz: $(command -v afl-fuzz)" || true
echo "CPU: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //') ($(nproc) threads)"

say "Done. Next:"
echo "  bash scripts/run_all_tests.sh        # all tests, about 10 minutes"
echo "  bash scripts/run_fuzz_24h.sh 24      # 24-hour fuzzing campaign"
