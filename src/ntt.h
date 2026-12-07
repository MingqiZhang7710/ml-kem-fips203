/*
 * ntt.h - Number-theoretic transform over Z_q[X]/(X^256 + 1).
 */
#ifndef MLKEM_NTT_H
#define MLKEM_NTT_H

#include <stdint.h>

#include "params.h"

/* zetas[i] = 17^BitRev7(i) * 2^16 mod q, centered (see scripts/gen_zetas.py) */
extern const int16_t mlkem_zetas[128];

/* Algorithm 9 (NTT). In place. Input |coeff| < q; output |coeff| < 8q. */
void mlkem_ntt(int16_t r[MLKEM_N]);

/*
 * Algorithm 10 (NTT^-1), multiplied by the Montgomery factor 2^16.
 * In place. Output |coeff| < q.
 */
void mlkem_invntt_tomont(int16_t r[MLKEM_N]);

/*
 * Algorithm 11 (MultiplyNTTs) for one pair of degree-1 factors,
 * i.e. Algorithm 12 (BaseCaseMultiply), with an extra factor 2^-16.
 */
void mlkem_basemul(int16_t r[2], const int16_t a[2], const int16_t b[2],
                   int16_t zeta);

#endif /* MLKEM_NTT_H */
