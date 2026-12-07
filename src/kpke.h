/*
 * kpke.h - K-PKE, the IND-CPA public-key encryption scheme underlying
 * ML-KEM (FIPS 203 Section 5). Not exposed publicly: K-PKE alone must not
 * be used as a standalone scheme (FIPS 203 Section 3.3).
 */
#ifndef MLKEM_KPKE_H
#define MLKEM_KPKE_H

#include <stdint.h>

#include "params.h"

#define mlkem_kpke_keygen MLKEM_NS(kpke_keygen)
#define mlkem_kpke_encrypt MLKEM_NS(kpke_encrypt)
#define mlkem_kpke_decrypt MLKEM_NS(kpke_decrypt)

/* Algorithm 13: K-PKE.KeyGen(d) */
void mlkem_kpke_keygen(uint8_t ek[MLKEM_PKE_EK_BYTES], uint8_t dk[MLKEM_PKE_DK_BYTES],
                       const uint8_t d[MLKEM_SYMBYTES]);

/* Algorithm 14: K-PKE.Encrypt(ek, m, r) */
void mlkem_kpke_encrypt(uint8_t c[MLKEM_CT_BYTES], const uint8_t ek[MLKEM_PKE_EK_BYTES],
                        const uint8_t m[MLKEM_SYMBYTES], const uint8_t r[MLKEM_SYMBYTES]);

/* Algorithm 15: K-PKE.Decrypt(dk, c) */
void mlkem_kpke_decrypt(uint8_t m[MLKEM_SYMBYTES], const uint8_t dk[MLKEM_PKE_DK_BYTES],
                        const uint8_t c[MLKEM_CT_BYTES]);

#endif /* MLKEM_KPKE_H */
