#!/usr/bin/env bash
# build_liboqs.sh - Build a minimal static liboqs (ML-KEM only) for
# differential testing and benchmarking.
#
# Usage: build_liboqs.sh <install prefix> [--portable]
#   --portable  disable AVX2/assembly (generic C only) for a like-for-like
#               performance comparison with this portable implementation.
set -euo pipefail

PREFIX="${1:?usage: $0 <install prefix> [--portable]}"
PORTABLE="${2:-}"
OQS_VERSION="${OQS_VERSION:-0.16.0}"

if [ -f "$PREFIX/lib/liboqs.a" ] || [ -f "$PREFIX/lib64/liboqs.a" ]; then
  echo "liboqs already installed in $PREFIX"
  exit 0
fi

src="$(mktemp -d)"
trap 'rm -rf "$src"' EXIT
git clone -q --depth 1 --branch "$OQS_VERSION" https://github.com/open-quantum-safe/liboqs "$src/liboqs"

extra=()
if [ "$PORTABLE" = "--portable" ]; then
  extra=(-DOQS_DIST_BUILD=OFF -DOQS_OPT_TARGET=generic)
fi

cmake -S "$src/liboqs" -B "$src/build" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
  -DOQS_USE_OPENSSL=OFF -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_MINIMAL_BUILD="KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024" \
  -DCMAKE_INSTALL_PREFIX="$PREFIX" "${extra[@]}" >/dev/null
cmake --build "$src/build" >/dev/null
cmake --install "$src/build" >/dev/null
echo "liboqs $OQS_VERSION ${PORTABLE:+(portable) }installed in $PREFIX"
