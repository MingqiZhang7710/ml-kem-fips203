/*
 * poly.h - Polynomials in R_q = Z_q[X]/(X^256 + 1) and the FIPS 203
 * auxiliary algorithms that operate on a single polynomial.
 * These are parameter-set independent; d and eta are passed explicitly.
 */
#ifndef MLKEM_POLY_H
#define MLKEM_POLY_H

#include <stdint.h>

#include "params.h"

typedef struct {
  int16_t coeffs[MLKEM_N];
} mlkem_poly;

/* Compress_d (Eq. 4.7): round(2^d / q * x) mod 2^d, x in [0, q). No division. */
uint16_t mlkem_compress(uint16_t x, unsigned d);
/* Decompress_d (Eq. 4.8): round(q / 2^d * y), y in [0, 2^d). */
uint16_t mlkem_decompress(uint16_t y, unsigned d);

/* ByteEncode_12 (Algorithm 5, d = 12). Input |coeff| < q. Output 384 bytes. */
void mlkem_poly_tobytes(uint8_t r[MLKEM_POLYBYTES], const mlkem_poly *a);
/* ByteDecode_12 (Algorithm 6, d = 12): coefficients reduced mod q. */
void mlkem_poly_frombytes(mlkem_poly *r, const uint8_t a[MLKEM_POLYBYTES]);

/* ByteEncode_d(Compress_d(a)). Input |coeff| < q. Output 32*d bytes. */
void mlkem_poly_compress_encode(uint8_t *r, const mlkem_poly *a, unsigned d);
/* Decompress_d(ByteDecode_d(a)). Input 32*d bytes. */
void mlkem_poly_decode_decompress(mlkem_poly *r, const uint8_t *a, unsigned d);

/* Decompress_1(ByteDecode_1(m)) - message to polynomial (constant time). */
void mlkem_poly_frommsg(mlkem_poly *r, const uint8_t msg[MLKEM_SYMBYTES]);
/* ByteEncode_1(Compress_1(a)) - polynomial to message (constant time). */
void mlkem_poly_tomsg(uint8_t msg[MLKEM_SYMBYTES], const mlkem_poly *a);

/* Algorithm 7: SampleNTT(rho || b0 || b1). Output coefficients in [0, q). */
void mlkem_poly_sample_ntt(mlkem_poly *r, const uint8_t rho[MLKEM_SYMBYTES],
                           uint8_t b0, uint8_t b1);
/* Algorithm 8: SamplePolyCBD_eta(B), B has 64*eta bytes. */
void mlkem_poly_cbd(mlkem_poly *r, const uint8_t *buf, unsigned eta);
/* SamplePolyCBD_eta(PRF_eta(sigma, nonce)) */
void mlkem_poly_getnoise(mlkem_poly *r, const uint8_t sigma[MLKEM_SYMBYTES],
                         uint8_t nonce, unsigned eta);

/* NTT / NTT^-1 on a polynomial (see ntt.h for bounds). */
void mlkem_poly_ntt(mlkem_poly *r);
void mlkem_poly_invntt_tomont(mlkem_poly *r);

/* Algorithm 11: MultiplyNTTs(a, b), result carries a factor 2^-16. */
void mlkem_poly_basemul_montgomery(mlkem_poly *r, const mlkem_poly *a,
                                   const mlkem_poly *b);
/* Multiply every coefficient by 2^16 mod q (convert into Montgomery form). */
void mlkem_poly_tomont(mlkem_poly *r);
/* Barrett-reduce every coefficient to [-(q-1)/2, (q-1)/2]. */
void mlkem_poly_reduce(mlkem_poly *r);
/* r = a + b, r = a - b (no reduction) */
void mlkem_poly_add(mlkem_poly *r, const mlkem_poly *a, const mlkem_poly *b);
void mlkem_poly_sub(mlkem_poly *r, const mlkem_poly *a, const mlkem_poly *b);

#endif /* MLKEM_POLY_H */
