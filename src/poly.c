/*
 * poly.c - Polynomial-level auxiliary algorithms (FIPS 203 Section 4.2).
 */
#include "poly.h"

#include "ct.h"
#include "ntt.h"
#include "reduce.h"
#include "symmetric.h"

/*
 * Compress_d(x) = round(x * 2^d / q) mod 2^d, for x in [0, q).
 *
 * KyberSlash (2024) showed that computing this with a '/' operator leaks
 * the secret through the variable latency of division on many CPUs. We
 * compute floor((x*2^d + q/2) / q) as a multiplication by
 * m = ceil(2^36 / q) = 20642679 followed by a shift. For all
 * numerators n < 2^23 used here the result is exact; tests/test_unit.c
 * checks this exhaustively for every x in [0, q) and every d used by ML-KEM.
 */
uint16_t mlkem_compress(uint16_t x, unsigned d) {
  uint64_t n = ((uint64_t)x << d) + MLKEM_Q / 2; /* MLKEM_Q / 2 = 1664 */
  uint64_t t = (n * 20642679u) >> 36;
  return (uint16_t)(t & ((1u << d) - 1));
}

/* Decompress_d(y) = round(y * q / 2^d). The divisor is a power of two. */
uint16_t mlkem_decompress(uint16_t y, unsigned d) {
  return (uint16_t)(((uint32_t)y * MLKEM_Q + (1u << (d - 1))) >> d);
}

/*
 * Generic ByteEncode_d (Algorithm 5): pack 256 d-bit integers,
 * little-endian bit order. Loop bounds depend only on d (public).
 */
static void byte_encode(uint8_t *out, const uint16_t a[MLKEM_N], unsigned d) {
  uint32_t buf = 0;
  unsigned bits = 0, i;
  size_t pos = 0;

  for (i = 0; i < MLKEM_N; i++) {
    buf |= (uint32_t)a[i] << bits;
    bits += d;
    while (bits >= 8) {
      out[pos++] = (uint8_t)buf;
      buf >>= 8;
      bits -= 8;
    }
  }
}

/* Generic ByteDecode_d (Algorithm 6) without the final mod-q step. */
static void byte_decode(uint16_t r[MLKEM_N], const uint8_t *in, unsigned d) {
  uint32_t buf = 0;
  unsigned bits = 0, i;
  size_t pos = 0;
  const uint32_t mask = (1u << d) - 1;

  for (i = 0; i < MLKEM_N; i++) {
    while (bits < d) {
      buf |= (uint32_t)in[pos++] << bits;
      bits += 8;
    }
    r[i] = (uint16_t)(buf & mask);
    buf >>= d;
    bits -= d;
  }
}

void mlkem_poly_tobytes(uint8_t r[MLKEM_POLYBYTES], const mlkem_poly *a) {
  uint16_t t[MLKEM_N];
  unsigned i;
  for (i = 0; i < MLKEM_N; i++) {
    t[i] = mlkem_to_unsigned(a->coeffs[i]);
  }
  byte_encode(r, t, 12);
  mlkem_zeroize(t, sizeof(t));
}

void mlkem_poly_frombytes(mlkem_poly *r, const uint8_t a[MLKEM_POLYBYTES]) {
  uint16_t t[MLKEM_N];
  unsigned i;
  byte_decode(t, a, 12);
  for (i = 0; i < MLKEM_N; i++) {
    /* Algorithm 6, d = 12: reduce mod q. Values are < 4096 < 2q, so one
     * branch-free conditional subtraction suffices. */
    int16_t v = (int16_t)(t[i] - MLKEM_Q);
    r->coeffs[i] = (int16_t)mlkem_to_unsigned(v);
  }
  mlkem_zeroize(t, sizeof(t));
}

void mlkem_poly_compress_encode(uint8_t *r, const mlkem_poly *a, unsigned d) {
  uint16_t t[MLKEM_N];
  unsigned i;
  for (i = 0; i < MLKEM_N; i++) {
    t[i] = mlkem_compress(mlkem_to_unsigned(a->coeffs[i]), d);
  }
  byte_encode(r, t, d);
  mlkem_zeroize(t, sizeof(t));
}

void mlkem_poly_decode_decompress(mlkem_poly *r, const uint8_t *a, unsigned d) {
  uint16_t t[MLKEM_N];
  unsigned i;
  byte_decode(t, a, d);
  for (i = 0; i < MLKEM_N; i++) {
    r->coeffs[i] = (int16_t)mlkem_decompress(t[i], d);
  }
}

void mlkem_poly_frommsg(mlkem_poly *r, const uint8_t msg[MLKEM_SYMBYTES]) {
  unsigned i, j;
  const int16_t half = (MLKEM_Q + 1) / 2; /* Decompress_1(1) = 1665 */

  for (i = 0; i < MLKEM_SYMBYTES; i++) {
    for (j = 0; j < 8; j++) {
      /* bit -> mask 0x0000 / 0xffff, behind a value barrier so the
       * compiler cannot turn this select into a branch on the secret. */
      uint32_t bit = mlkem_value_barrier_u32((uint32_t)(msg[i] >> j) & 1u);
      int16_t mask = (int16_t)(0u - bit);
      r->coeffs[8 * i + j] = (int16_t)(mask & half);
    }
  }
}

void mlkem_poly_tomsg(uint8_t msg[MLKEM_SYMBYTES], const mlkem_poly *a) {
  unsigned i, j;

  for (i = 0; i < MLKEM_SYMBYTES; i++) {
    msg[i] = 0;
    for (j = 0; j < 8; j++) {
      uint16_t t = mlkem_compress(mlkem_to_unsigned(a->coeffs[8 * i + j]), 1);
      msg[i] |= (uint8_t)(t << j);
    }
  }
}

/*
 * Algorithm 7: SampleNTT. Rejection sampling of uniform coefficients mod q
 * from SHAKE128(rho || b0 || b1). The number of iterations depends on the
 * XOF output, but that output is derived only from the public seed rho, so
 * this is not a timing leak.
 */
void mlkem_poly_sample_ntt(mlkem_poly *r, const uint8_t rho[MLKEM_SYMBYTES],
                           uint8_t b0, uint8_t b1) {
  mlkem_xof_ctx ctx;
  uint8_t buf[MLKEM_XOF_BLOCKBYTES]; /* 168 = 56 * 3 */
  unsigned j = 0, pos;

  mlkem_xof_absorb(&ctx, rho, b0, b1);
  while (j < MLKEM_N) {
    mlkem_xof_squeeze(buf, sizeof(buf), &ctx);
    for (pos = 0; pos + 3 <= sizeof(buf) && j < MLKEM_N; pos += 3) {
      uint16_t d1 = (uint16_t)(buf[pos] | ((uint16_t)(buf[pos + 1] & 0x0f) << 8));
      uint16_t d2 = (uint16_t)((buf[pos + 1] >> 4) | ((uint16_t)buf[pos + 2] << 4));
      if (d1 < MLKEM_Q) {
        r->coeffs[j++] = (int16_t)d1;
      }
      if (d2 < MLKEM_Q && j < MLKEM_N) {
        r->coeffs[j++] = (int16_t)d2;
      }
    }
  }
}

/*
 * Algorithm 8: SamplePolyCBD_eta. Coefficient i is
 *   sum_{k<eta} b[2*i*eta + k]  -  sum_{k<eta} b[2*i*eta + eta + k]
 * where b = BytesToBits(B) (little-endian bit order). Straight-line bit
 * arithmetic: no branches or table lookups on the secret bits.
 */
static inline unsigned get_bit(const uint8_t *buf, unsigned idx) {
  return (unsigned)(buf[idx >> 3] >> (idx & 7)) & 1u;
}

void mlkem_poly_cbd(mlkem_poly *r, const uint8_t *buf, unsigned eta) {
  unsigned i, k;
  for (i = 0; i < MLKEM_N; i++) {
    unsigned base = 2 * i * eta;
    int x = 0, y = 0;
    for (k = 0; k < eta; k++) {
      x += (int)get_bit(buf, base + k);
      y += (int)get_bit(buf, base + eta + k);
    }
    r->coeffs[i] = (int16_t)(x - y);
  }
}

void mlkem_poly_getnoise(mlkem_poly *r, const uint8_t sigma[MLKEM_SYMBYTES],
                         uint8_t nonce, unsigned eta) {
  uint8_t buf[64 * 3]; /* 64 * eta, eta <= 3 */
  mlkem_prf(buf, 64 * eta, sigma, nonce);
  mlkem_poly_cbd(r, buf, eta);
  mlkem_zeroize(buf, sizeof(buf));
}

void mlkem_poly_ntt(mlkem_poly *r) {
  mlkem_ntt(r->coeffs);
  mlkem_poly_reduce(r);
}

void mlkem_poly_invntt_tomont(mlkem_poly *r) { mlkem_invntt_tomont(r->coeffs); }

void mlkem_poly_basemul_montgomery(mlkem_poly *r, const mlkem_poly *a,
                                   const mlkem_poly *b) {
  unsigned i;
  /* gamma_i = zeta^(2*BitRev7(i)+1) = +/- zetas[64 + i/2] */
  for (i = 0; i < MLKEM_N / 4; i++) {
    mlkem_basemul(&r->coeffs[4 * i], &a->coeffs[4 * i], &b->coeffs[4 * i],
                  mlkem_zetas[64 + i]);
    mlkem_basemul(&r->coeffs[4 * i + 2], &a->coeffs[4 * i + 2],
                  &b->coeffs[4 * i + 2], (int16_t)-mlkem_zetas[64 + i]);
  }
}

void mlkem_poly_tomont(mlkem_poly *r) {
  unsigned i;
  const int16_t f = (int16_t)((1ULL << 32) % MLKEM_Q); /* 2^32 mod q = 1353 */
  for (i = 0; i < MLKEM_N; i++) {
    r->coeffs[i] = mlkem_montgomery_reduce((int32_t)r->coeffs[i] * f);
  }
}

void mlkem_poly_reduce(mlkem_poly *r) {
  unsigned i;
  for (i = 0; i < MLKEM_N; i++) {
    r->coeffs[i] = mlkem_barrett_reduce(r->coeffs[i]);
  }
}

void mlkem_poly_add(mlkem_poly *r, const mlkem_poly *a, const mlkem_poly *b) {
  unsigned i;
  for (i = 0; i < MLKEM_N; i++) {
    r->coeffs[i] = (int16_t)(a->coeffs[i] + b->coeffs[i]);
  }
}

void mlkem_poly_sub(mlkem_poly *r, const mlkem_poly *a, const mlkem_poly *b) {
  unsigned i;
  for (i = 0; i < MLKEM_N; i++) {
    r->coeffs[i] = (int16_t)(a->coeffs[i] - b->coeffs[i]);
  }
}
