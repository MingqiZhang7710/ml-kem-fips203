/*
 * fuzz_roundtrip.c - Fuzz the full KeyGen -> Encaps -> Decaps pipeline over
 * fuzzer-chosen seeds, then corrupt the ciphertext at a fuzzer-chosen spot.
 *
 * Input layout: d (32) || z (32) || m (32) || pos (2) || flip (1), zero-padded.
 * Oracles:
 *   - generated keys pass both FIPS 203 input checks;
 *   - Decaps(Encaps) recovers the same shared secret (correctness);
 *   - the corrupted ciphertext decapsulates to J(z || c').
 */
#include "fuzz_common.h"
#include "symmetric.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static uint8_t ek[EK_BYTES], dk[DK_BYTES], c[CT_BYTES];
  uint8_t d[32], z[32], m[32], pos_b[2], flip, k1[32], k2[32], kbar[32];
  size_t pos;

  take(d, 32, &data, &size);
  take(z, 32, &data, &size);
  take(m, 32, &data, &size);
  take(pos_b, 2, &data, &size);
  take(&flip, 1, &data, &size);

  FZ(keypair_derand)(ek, dk, d, z);
  FUZZ_ASSERT(FZ(check_ek)(ek) == 0, "generated ek fails modulus check");
  FUZZ_ASSERT(FZ(check_dk)(dk) == 0, "generated dk fails hash check");
  FUZZ_ASSERT(FZ(encaps_derand)(c, k1, ek, m) == 0, "encaps failed");
  FUZZ_ASSERT(FZ(decaps)(k2, c, dk) == 0, "decaps failed");
  FUZZ_ASSERT(memcmp(k1, k2, 32) == 0, "decaps(encaps) mismatch");

  if (flip == 0) flip = 1;
  pos = ((size_t)pos_b[0] | ((size_t)pos_b[1] << 8)) % CT_BYTES;
  c[pos] ^= flip;
  FUZZ_ASSERT(FZ(decaps)(k2, c, dk) == 0, "decaps failed on corrupted ct");
  mlkem_hash_j(kbar, z, c, CT_BYTES);
  FUZZ_ASSERT(memcmp(k2, kbar, 32) == 0, "corrupted ct: not implicit rejection");
  return 0;
}
