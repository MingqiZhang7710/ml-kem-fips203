/*
 * fuzz_ek.c - Fuzz encapsulation-key parsing (FIPS 203 Section 7.2) and
 * Encaps with attacker-controlled encapsulation keys.
 *
 * Input layout: ek (EK_BYTES) || m (32), zero-padded.
 * Oracles:
 *   - check_ek agrees with an independent reimplementation of the
 *     modulus check;
 *   - encaps_derand fails exactly when the key is invalid;
 *   - encaps on a valid key is deterministic.
 */
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint8_t ek[EK_BYTES], m[32], c1[CT_BYTES], c2[CT_BYTES], k1[32], k2[32];
  int valid, rc;

  take(ek, sizeof(ek), &data, &size);
  take(m, sizeof(m), &data, &size);

  valid = ref_ek_valid(ek);
  FUZZ_ASSERT((FZ(check_ek)(ek) == 0) == valid, "check_ek disagrees with reference");

  rc = FZ(encaps_derand)(c1, k1, ek, m);
  FUZZ_ASSERT((rc == 0) == valid, "encaps accepted/rejected wrong key");
  if (valid) {
    FUZZ_ASSERT(FZ(encaps_derand)(c2, k2, ek, m) == 0, "encaps not repeatable");
    FUZZ_ASSERT(memcmp(c1, c2, CT_BYTES) == 0 && memcmp(k1, k2, 32) == 0,
                "encaps not deterministic");
  }
  return 0;
}
