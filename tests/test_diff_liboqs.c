/*
 * test_diff_liboqs.c - Deterministic differential test against liboqs.
 *
 * For N random seeds per parameter set, checks byte-for-byte equality of
 * KeyGen, Encaps, Decaps (honest and corrupted ciphertexts) and of the
 * accept/reject decision on random (mostly invalid) encapsulation keys.
 *
 * Usage: test_diff_liboqs [iterations]   (default 1000)
 */
#include <oqs/oqs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mlkem.h"

static uint64_t rng_state = 0xD1FFD1FFD1FF1234ull;
static uint8_t rng8(void) {
  rng_state ^= rng_state >> 12;
  rng_state ^= rng_state << 25;
  rng_state ^= rng_state >> 27;
  return (uint8_t)((rng_state * 2685821657736338717ull) >> 56);
}
static void fill(uint8_t *p, size_t n) {
  while (n--) *p++ = rng8();
}

#define DIFF_PARAMSET(P)                                                         \
  static int diff_##P(long iters) {                                              \
    static uint8_t ek1[MLKEM##P##_EK_BYTES], ek2[MLKEM##P##_EK_BYTES];           \
    static uint8_t dk1[MLKEM##P##_DK_BYTES], dk2[MLKEM##P##_DK_BYTES];           \
    static uint8_t c1[MLKEM##P##_CT_BYTES], c2[MLKEM##P##_CT_BYTES];             \
    uint8_t seed[64], m[32], k1[32], k2[32];                                     \
    long i, bad = 0, ek_rejects = 0;                                             \
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_##P);                          \
    if (kem == NULL) {                                                           \
      printf("liboqs: ML-KEM-" #P " not enabled\n");                             \
      return 1;                                                                  \
    }                                                                            \
    for (i = 0; i < iters; i++) {                                                \
      fill(seed, 64);                                                            \
      fill(m, 32);                                                               \
      mlkem##P##_keypair_derand(ek1, dk1, seed, seed + 32);                      \
      OQS_KEM_keypair_derand(kem, ek2, dk2, seed);                               \
      bad += memcmp(ek1, ek2, sizeof(ek1)) != 0 || memcmp(dk1, dk2, sizeof(dk1)) != 0; \
      mlkem##P##_encaps_derand(c1, k1, ek1, m);                                  \
      OQS_KEM_encaps_derand(kem, c2, k2, ek1, m);                                \
      bad += memcmp(c1, c2, sizeof(c1)) != 0 || memcmp(k1, k2, 32) != 0;         \
      mlkem##P##_decaps(k1, c1, dk1);                                            \
      OQS_KEM_decaps(kem, k2, c1, dk1);                                          \
      bad += memcmp(k1, k2, 32) != 0;                                            \
      c1[(size_t)rng8() * (size_t)rng8() % sizeof(c1)] ^= (uint8_t)(1u << (i & 7)); \
      mlkem##P##_decaps(k1, c1, dk1);                                            \
      OQS_KEM_decaps(kem, k2, c1, dk1);                                          \
      bad += memcmp(k1, k2, 32) != 0;                                            \
      /* random ek: almost always fails the modulus check */                     \
      fill(ek2, sizeof(ek2));                                                    \
      if (i % 2) memcpy(ek2, ek1, sizeof(ek1) - 32); /* valid t, random rho */  \
      {                                                                          \
        int r1 = mlkem##P##_encaps_derand(c1, k1, ek2, m);                       \
        int r2 = OQS_KEM_encaps_derand(kem, c2, k2, ek2, m) == OQS_SUCCESS ? 0 : -1; \
        bad += r1 != r2;                                                         \
        if (r1 == 0 && r2 == 0) {                                                \
          bad += memcmp(c1, c2, sizeof(c1)) != 0 || memcmp(k1, k2, 32) != 0;     \
        }                                                                        \
        ek_rejects += r1 != 0;                                                   \
      }                                                                          \
    }                                                                            \
    OQS_KEM_free(kem);                                                           \
    printf("ML-KEM-%-5s %ld iterations, %ld mismatches (%ld invalid ek rejected by both)\n", \
           #P, iters, bad, ek_rejects);                                          \
    return bad != 0;                                                             \
  }

DIFF_PARAMSET(512)
DIFF_PARAMSET(768)
DIFF_PARAMSET(1024)

int main(int argc, char **argv) {
  long iters = argc > 1 ? atol(argv[1]) : 1000;
  int fail = 0;
  fail |= diff_512(iters);
  fail |= diff_768(iters);
  fail |= diff_1024(iters);
  printf(fail ? "differential test FAILED\n" : "differential test passed\n");
  return fail;
}
