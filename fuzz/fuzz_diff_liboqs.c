/*
 * fuzz_diff_liboqs.c - Differential fuzzing against liboqs (mlkem-native).
 *
 * Same seeds in, so every output must be byte-for-byte identical.
 *
 * Input layout: mode (1) || rest
 *   mode even: rest = d (32) || z (32) || m (32) || mutation (CT_BYTES)
 *              compare KeyGen (ek, dk), Encaps (c, K), Decaps on the honest
 *              ciphertext, and Decaps on c XOR mutation (implicit rejection).
 *   mode odd:  rest = ek (EK_BYTES) || m (32)
 *              compare Encaps on an arbitrary, possibly invalid, ek:
 *              both must accept/reject alike and agree on (c, K).
 */
#include <oqs/oqs.h>

#include "fuzz_common.h"

#define OQS_NAME_(p) OQS_KEM_alg_ml_kem_##p
#define OQS_NAME(p) OQS_NAME_(p)

static OQS_KEM *oqs(void) {
  static OQS_KEM *kem = NULL;
  if (kem == NULL) {
    kem = OQS_KEM_new(OQS_NAME(MLKEM_FUZZ_P));
    FUZZ_ASSERT(kem != NULL, "liboqs: algorithm not enabled");
    FUZZ_ASSERT(kem->length_public_key == EK_BYTES &&
                    kem->length_secret_key == DK_BYTES &&
                    kem->length_ciphertext == CT_BYTES,
                "liboqs: size mismatch");
  }
  return kem;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static uint8_t ek1[EK_BYTES], ek2[EK_BYTES], dk1[DK_BYTES], dk2[DK_BYTES];
  static uint8_t c1[CT_BYTES], c2[CT_BYTES], mut[CT_BYTES];
  uint8_t mode, seed[64], m[32], k1[32], k2[32];
  OQS_KEM *kem = oqs();
  size_t i;

  take(&mode, 1, &data, &size);

  if ((mode & 1) == 0) {
    take(seed, 64, &data, &size); /* d || z, the liboqs keypair_derand seed */
    take(m, 32, &data, &size);
    take(mut, CT_BYTES, &data, &size);

    FZ(keypair_derand)(ek1, dk1, seed, seed + 32);
    FUZZ_ASSERT(OQS_KEM_keypair_derand(kem, ek2, dk2, seed) == OQS_SUCCESS, "oqs keypair");
    FUZZ_ASSERT(memcmp(ek1, ek2, EK_BYTES) == 0, "KeyGen: ek differs from liboqs");
    FUZZ_ASSERT(memcmp(dk1, dk2, DK_BYTES) == 0, "KeyGen: dk differs from liboqs");

    FUZZ_ASSERT(FZ(encaps_derand)(c1, k1, ek1, m) == 0, "encaps");
    FUZZ_ASSERT(OQS_KEM_encaps_derand(kem, c2, k2, ek1, m) == OQS_SUCCESS, "oqs encaps");
    FUZZ_ASSERT(memcmp(c1, c2, CT_BYTES) == 0, "Encaps: c differs from liboqs");
    FUZZ_ASSERT(memcmp(k1, k2, 32) == 0, "Encaps: K differs from liboqs");

    for (i = 0; i < CT_BYTES; i++) c1[i] ^= mut[i];
    FUZZ_ASSERT(FZ(decaps)(k1, c1, dk1) == 0, "decaps");
    FUZZ_ASSERT(OQS_KEM_decaps(kem, k2, c1, dk1) == OQS_SUCCESS, "oqs decaps");
    FUZZ_ASSERT(memcmp(k1, k2, 32) == 0, "Decaps: K differs from liboqs");
  } else {
    int rc1, rc2;
    take(ek1, EK_BYTES, &data, &size);
    take(m, 32, &data, &size);
    rc1 = FZ(encaps_derand)(c1, k1, ek1, m);
    rc2 = OQS_KEM_encaps_derand(kem, c2, k2, ek1, m) == OQS_SUCCESS ? 0 : -1;
    FUZZ_ASSERT(rc1 == rc2, "Encaps: ek accepted/rejected differently from liboqs");
    if (rc1 == 0) {
      FUZZ_ASSERT(memcmp(c1, c2, CT_BYTES) == 0 && memcmp(k1, k2, 32) == 0,
                  "Encaps on fuzzed ek differs from liboqs");
    }
  }
  return 0;
}
