/*
 * reduce.h - Modular reduction mod q = 3329 without division.
 */
#ifndef MLKEM_REDUCE_H
#define MLKEM_REDUCE_H

#include <stdint.h>

#include "params.h"

#define MLKEM_MONT (-1044) /* 2^16 mod q, centered */
#define MLKEM_QINV (-3327) /* q^-1 mod 2^16, as signed 16-bit */

/*
 * Montgomery reduction: for a in [-q*2^15, q*2^15), returns
 * r = a * 2^-16 mod q with r in (-q, q).
 * No division and no data-dependent branch.
 */
static inline int16_t mlkem_montgomery_reduce(int32_t a) {
  /* t = a * q^-1 mod 2^16 (low 16 bits only) */
  int16_t t = (int16_t)(uint16_t)((uint32_t)(uint16_t)a * (uint16_t)MLKEM_QINV);
  /* a - t*q is divisible by 2^16; the shift is exact. */
  return (int16_t)((a - (int32_t)t * MLKEM_Q) >> 16);
}

/*
 * Barrett reduction: returns the centered representative of a mod q,
 * i.e. r in [-(q-1)/2, (q-1)/2] with r = a mod q.
 */
static inline int16_t mlkem_barrett_reduce(int16_t a) {
  /* v = round(2^26 / q) = 20159 (a compile-time constant, not a runtime division) */
  const int32_t v = ((1 << 26) + MLKEM_Q / 2) / MLKEM_Q;
  /* t = round(a / q), computed as round(a * v / 2^26) */
  int32_t t = ((int32_t)v * a + (1 << 25)) >> 26;
  return (int16_t)(a - t * MLKEM_Q);
}

/* a * b * 2^-16 mod q, result in (-q, q). */
static inline int16_t mlkem_fqmul(int16_t a, int16_t b) {
  return mlkem_montgomery_reduce((int32_t)a * b);
}

/*
 * Map a coefficient in (-q, q) to its canonical representative in [0, q)
 * without a branch: add q if the sign bit is set.
 */
static inline uint16_t mlkem_to_unsigned(int16_t a) {
  int16_t mask = (int16_t)(a >> 15); /* 0 or -1 (arithmetic shift) */
  return (uint16_t)(a + (mask & MLKEM_Q));
}

#endif /* MLKEM_REDUCE_H */
