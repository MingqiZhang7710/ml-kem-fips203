/*
 * fuzz_dk.c - Fuzz decapsulation-key parsing (FIPS 203 Section 7.3) and
 * Decaps with attacker-controlled decapsulation keys.
 *
 * Input layout: mode (1) || dk (DK_BYTES) || c (CT_BYTES), zero-padded.
 * If mode bit 0 is set, the harness rewrites H(ek) inside dk so the hash
 * check passes; this lets the fuzzer reach Decrypt/Encrypt with arbitrary
 * secret vectors and arbitrary (even out-of-range) embedded ek values.
 *
 * Oracles:
 *   - check_dk agrees with an independent SHA3-256 computation;
 *   - decaps fails exactly when check_dk fails, and then zeroes K.
 */
#include "fuzz_common.h"
#include "../third_party/tiny_sha3/sha3.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint8_t mode, dk[DK_BYTES], c[CT_BYTES], k[32], h[32];
  const uint8_t zero[32] = {0};
  int valid, rc;

  take(&mode, 1, &data, &size);
  take(dk, sizeof(dk), &data, &size);
  take(c, sizeof(c), &data, &size);

  sha3(dk + PKE_DK_BYTES, EK_BYTES, h, 32);
  if (mode & 1) {
    memcpy(dk + PKE_DK_BYTES + EK_BYTES, h, 32);
  }
  valid = memcmp(h, dk + PKE_DK_BYTES + EK_BYTES, 32) == 0;

  FUZZ_ASSERT((FZ(check_dk)(dk) == 0) == valid, "check_dk disagrees with reference");
  memset(k, 0xAA, sizeof(k));
  rc = FZ(decaps)(k, c, dk);
  FUZZ_ASSERT((rc == 0) == valid, "decaps accepted/rejected wrong key");
  if (!valid) {
    FUZZ_ASSERT(memcmp(k, zero, 32) == 0, "rejected dk but K not zeroed");
  }
  return 0;
}
