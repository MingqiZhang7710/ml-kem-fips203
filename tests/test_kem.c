/*
 * test_kem.c - End-to-end tests for ML-KEM-512/768/1024:
 * round trips, determinism, implicit rejection and the FIPS 203 input checks.
 */
#include <stdio.h>
#include <string.h>

#include "mlkem.h"
#include "symmetric.h"

static int failures = 0;

#define CHECK(cond, ...)                                                       \
  do {                                                                         \
    if (!(cond)) {                                                             \
      failures++;                                                              \
      printf("FAIL %s:%d: ", __FILE__, __LINE__);                              \
      printf(__VA_ARGS__);                                                     \
      printf("\n");                                                            \
    }                                                                          \
  } while (0)

static uint64_t rng_state = 0x0123456789ABCDEFull;
static uint8_t rng8(void) {
  rng_state ^= rng_state >> 12;
  rng_state ^= rng_state << 25;
  rng_state ^= rng_state >> 27;
  return (uint8_t)((rng_state * 2685821657736338717ull) >> 56);
}
static void fill(uint8_t *p, size_t n) {
  while (n--) *p++ = rng8();
}

#define TEST_PARAMSET(P, EXPECT_EK, EXPECT_DK, EXPECT_CT)                      \
  static void test_##P(void) {                                                 \
    static uint8_t ek[MLKEM##P##_EK_BYTES], dk[MLKEM##P##_DK_BYTES];           \
    static uint8_t ek2[MLKEM##P##_EK_BYTES], dk2[MLKEM##P##_DK_BYTES];         \
    static uint8_t c[MLKEM##P##_CT_BYTES], c2[MLKEM##P##_CT_BYTES];            \
    uint8_t k1[32], k2[32], kbar[32], d[32], z[32], m[32];                     \
    const size_t off_ek = (MLKEM##P##_DK_BYTES - 64 - MLKEM##P##_EK_BYTES);    \
    const size_t off_h = off_ek + MLKEM##P##_EK_BYTES;                         \
    const size_t off_z = off_h + 32;                                           \
    int i;                                                                     \
    CHECK(MLKEM##P##_EK_BYTES == EXPECT_EK, "ek size");                        \
    CHECK(MLKEM##P##_DK_BYTES == EXPECT_DK, "dk size");                        \
    CHECK(MLKEM##P##_CT_BYTES == EXPECT_CT, "ct size");                        \
                                                                               \
    /* randomized round trips through the OS RNG */                            \
    for (i = 0; i < 50; i++) {                                                 \
      CHECK(mlkem##P##_keypair(ek, dk) == 0, "keypair");                       \
      CHECK(mlkem##P##_encaps(c, k1, ek) == 0, "encaps");                      \
      CHECK(mlkem##P##_decaps(k2, c, dk) == 0, "decaps");                      \
      CHECK(memcmp(k1, k2, 32) == 0, #P " roundtrip %d", i);                   \
    }                                                                          \
                                                                               \
    /* derandomized API is deterministic and matches the layout of dk */       \
    fill(d, 32);                                                               \
    fill(z, 32);                                                               \
    fill(m, 32);                                                               \
    mlkem##P##_keypair_derand(ek, dk, d, z);                                   \
    mlkem##P##_keypair_derand(ek2, dk2, d, z);                                 \
    CHECK(memcmp(ek, ek2, sizeof(ek)) == 0 && memcmp(dk, dk2, sizeof(dk)) == 0, \
          #P " keygen deterministic");                                         \
    CHECK(memcmp(dk + off_ek, ek, sizeof(ek)) == 0, #P " dk embeds ek");       \
    CHECK(memcmp(dk + off_z, z, 32) == 0, #P " dk embeds z");                  \
    CHECK(mlkem##P##_check_ek(ek) == 0, #P " check_ek valid");                 \
    CHECK(mlkem##P##_check_dk(dk) == 0, #P " check_dk valid");                 \
    CHECK(mlkem##P##_encaps_derand(c, k1, ek, m) == 0, "encaps_derand");       \
    CHECK(mlkem##P##_encaps_derand(c2, k2, ek, m) == 0, "encaps_derand");      \
    CHECK(memcmp(c, c2, sizeof(c)) == 0 && memcmp(k1, k2, 32) == 0,            \
          #P " encaps deterministic");                                         \
    CHECK(mlkem##P##_decaps(k2, c, dk) == 0 && memcmp(k1, k2, 32) == 0,        \
          #P " derand roundtrip");                                             \
                                                                               \
    /* implicit rejection: any modified ciphertext gives K_bar = J(z || c) */  \
    for (i = 0; i < 20; i++) {                                                 \
      memcpy(c2, c, sizeof(c));                                                \
      c2[(size_t)rng8() * 7 % sizeof(c2)] ^= (uint8_t)(1u << (i % 8));         \
      CHECK(mlkem##P##_decaps(k2, c2, dk) == 0, "decaps modified");            \
      mlkem_hash_j(kbar, z, c2, sizeof(c2));                                   \
      CHECK(memcmp(k2, kbar, 32) == 0, #P " implicit rejection key %d", i);    \
      CHECK(memcmp(k2, k1, 32) != 0, #P " rejection differs from real key");   \
    }                                                                          \
                                                                               \
    /* Section 7.2 modulus check: set the first 12-bit value of ek to 4095 */  \
    memcpy(ek2, ek, sizeof(ek));                                               \
    ek2[0] = 0xff;                                                             \
    ek2[1] = (uint8_t)(ek2[1] | 0x0f);                                         \
    CHECK(mlkem##P##_check_ek(ek2) == -1, #P " check_ek rejects >= q");        \
    CHECK(mlkem##P##_encaps_derand(c2, k2, ek2, m) == -1,                      \
          #P " encaps rejects bad ek");                                        \
    /* exactly q is also invalid; q - 1 is valid */                            \
    ek2[0] = (uint8_t)(3329 & 0xff);                                           \
    ek2[1] = (uint8_t)((ek2[1] & 0xf0) | (3329 >> 8));                         \
    CHECK(mlkem##P##_check_ek(ek2) == -1, #P " check_ek rejects q");           \
    ek2[0] = (uint8_t)(3328 & 0xff);                                           \
    CHECK(mlkem##P##_check_ek(ek2) == 0, #P " check_ek accepts q-1");          \
    /* last coefficient of the last polynomial */                              \
    memcpy(ek2, ek, sizeof(ek));                                               \
    ek2[MLKEM##P##_EK_BYTES - 33] = 0xff;                                   \
    CHECK(mlkem##P##_check_ek(ek2) == -1, #P " check_ek rejects last coeff");  \
                                                                               \
    /* Section 7.3 hash check */                                               \
    memcpy(dk2, dk, sizeof(dk));                                               \
    dk2[off_h] ^= 1;                                                           \
    CHECK(mlkem##P##_check_dk(dk2) == -1, #P " check_dk rejects bad H");       \
    CHECK(mlkem##P##_decaps(k2, c, dk2) == -1, #P " decaps rejects bad dk");   \
    memcpy(dk2, dk, sizeof(dk));                                               \
    dk2[off_ek + 5] ^= 1; /* ek inside dk no longer matches H(ek) */           \
    CHECK(mlkem##P##_check_dk(dk2) == -1, #P " check_dk rejects bad ek");      \
  }

TEST_PARAMSET(512, 800, 1632, 768)
TEST_PARAMSET(768, 1184, 2400, 1088)
TEST_PARAMSET(1024, 1568, 3168, 1568)

int main(void) {
  test_512();
  test_768();
  test_1024();
  if (failures) {
    printf("test_kem: %d failure(s)\n", failures);
    return 1;
  }
  printf("test_kem: all tests passed\n");
  return 0;
}
