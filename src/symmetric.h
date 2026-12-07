/*
 * symmetric.h - Hash functions and XOF used by ML-KEM (FIPS 203 Section 4.1).
 *
 *   H(s)      = SHA3-256(s)
 *   J(s)      = SHAKE256(s, 8*32)
 *   G(c)      = SHA3-512(c), split into two 32-byte halves
 *   PRF_eta(s, b) = SHAKE256(s || b, 8*64*eta)
 *   XOF       = SHAKE128 (incremental), used by SampleNTT
 *
 * Backed by tiny_sha3 (third_party/tiny_sha3, MIT license).
 */
#ifndef MLKEM_SYMMETRIC_H
#define MLKEM_SYMMETRIC_H

#include <stddef.h>
#include <stdint.h>

#include "../third_party/tiny_sha3/sha3.h"
#include "params.h"

#define MLKEM_XOF_BLOCKBYTES 168 /* SHAKE128 rate */

typedef sha3_ctx_t mlkem_xof_ctx;

void mlkem_hash_h(uint8_t out[32], const uint8_t *in, size_t inlen);
void mlkem_hash_g(uint8_t out[64], const uint8_t *in, size_t inlen);
/* J(z || c) for implicit rejection */
void mlkem_hash_j(uint8_t out[32], const uint8_t z[32], const uint8_t *c,
                  size_t clen);
/* PRF_eta(s, b): out has length 64*eta */
void mlkem_prf(uint8_t *out, size_t outlen, const uint8_t s[32], uint8_t b);

/* XOF.Init + XOF.Absorb(rho || b0 || b1) */
void mlkem_xof_absorb(mlkem_xof_ctx *ctx, const uint8_t rho[32], uint8_t b0,
                      uint8_t b1);
/* XOF.Squeeze */
void mlkem_xof_squeeze(uint8_t *out, size_t outlen, mlkem_xof_ctx *ctx);

#endif /* MLKEM_SYMMETRIC_H */
