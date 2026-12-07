/*
 * mlkem.h - Public API for ML-KEM (FIPS 203), parameter sets 512 / 768 / 1024.
 *
 * Educational / research implementation. NOT AUDITED. Do not use in production.
 *
 * All functions return 0 on success and -1 if FIPS 203 input checking fails
 * (Section 7.2 modulus check on ek, Section 7.3 hash check on dk) or if the
 * system random number generator fails.
 *
 * The *_derand functions take the randomness as explicit inputs
 * (d, z for KeyGen; m for Encaps). They correspond to
 * ML-KEM.KeyGen_internal (Algorithm 16) and ML-KEM.Encaps_internal
 * (Algorithm 17) and exist for known-answer tests, differential testing and
 * fuzzing. Production callers should use the randomized functions.
 */
#ifndef MLKEM_H
#define MLKEM_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MLKEM_SEED_BYTES 32 /* d, z, m */
#define MLKEM_SS_BYTES 32   /* shared secret K */

/* Sizes from FIPS 203 Table 3. */
#define MLKEM512_EK_BYTES 800
#define MLKEM512_DK_BYTES 1632
#define MLKEM512_CT_BYTES 768

#define MLKEM768_EK_BYTES 1184
#define MLKEM768_DK_BYTES 2400
#define MLKEM768_CT_BYTES 1088

#define MLKEM1024_EK_BYTES 1568
#define MLKEM1024_DK_BYTES 3168
#define MLKEM1024_CT_BYTES 1568

#define MLKEM_DECLARE_API(P)                                                   \
  /* ML-KEM.KeyGen (Algorithm 19) */                                           \
  int mlkem##P##_keypair(uint8_t ek[MLKEM##P##_EK_BYTES],                      \
                         uint8_t dk[MLKEM##P##_DK_BYTES]);                     \
  /* ML-KEM.KeyGen_internal (Algorithm 16) */                                  \
  int mlkem##P##_keypair_derand(uint8_t ek[MLKEM##P##_EK_BYTES],               \
                                uint8_t dk[MLKEM##P##_DK_BYTES],               \
                                const uint8_t d[MLKEM_SEED_BYTES],             \
                                const uint8_t z[MLKEM_SEED_BYTES]);            \
  /* ML-KEM.Encaps (Algorithm 20), includes the ek modulus check */            \
  int mlkem##P##_encaps(uint8_t c[MLKEM##P##_CT_BYTES],                        \
                        uint8_t K[MLKEM_SS_BYTES],                             \
                        const uint8_t ek[MLKEM##P##_EK_BYTES]);                \
  /* ML-KEM.Encaps_internal (Algorithm 17), includes the ek modulus check */   \
  int mlkem##P##_encaps_derand(uint8_t c[MLKEM##P##_CT_BYTES],                 \
                               uint8_t K[MLKEM_SS_BYTES],                      \
                               const uint8_t ek[MLKEM##P##_EK_BYTES],          \
                               const uint8_t m[MLKEM_SEED_BYTES]);             \
  /* ML-KEM.Decaps (Algorithm 21), includes the dk hash check */               \
  int mlkem##P##_decaps(uint8_t K[MLKEM_SS_BYTES],                             \
                        const uint8_t c[MLKEM##P##_CT_BYTES],                  \
                        const uint8_t dk[MLKEM##P##_DK_BYTES]);                \
  /* Section 7.2 encapsulation key check: 0 if valid, -1 otherwise */         \
  int mlkem##P##_check_ek(const uint8_t ek[MLKEM##P##_EK_BYTES]);              \
  /* Section 7.3 decapsulation key hash check: 0 if valid, -1 otherwise */     \
  int mlkem##P##_check_dk(const uint8_t dk[MLKEM##P##_DK_BYTES]);

MLKEM_DECLARE_API(512)
MLKEM_DECLARE_API(768)
MLKEM_DECLARE_API(1024)

#undef MLKEM_DECLARE_API

#ifdef __cplusplus
}
#endif

#endif /* MLKEM_H */
