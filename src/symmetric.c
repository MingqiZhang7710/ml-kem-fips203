/*
 * symmetric.c - Thin wrappers mapping FIPS 203 H, J, G, PRF and XOF onto
 * SHA3/SHAKE from tiny_sha3. Every context that may hold secret data is
 * zeroized before return.
 */
#include "symmetric.h"

#include "ct.h"

void mlkem_hash_h(uint8_t out[32], const uint8_t *in, size_t inlen) {
  sha3_ctx_t ctx;
  sha3_init(&ctx, 32);
  sha3_update(&ctx, in, inlen);
  sha3_final(out, &ctx);
  mlkem_zeroize(&ctx, sizeof(ctx));
}

void mlkem_hash_g(uint8_t out[64], const uint8_t *in, size_t inlen) {
  sha3_ctx_t ctx;
  sha3_init(&ctx, 64);
  sha3_update(&ctx, in, inlen);
  sha3_final(out, &ctx);
  mlkem_zeroize(&ctx, sizeof(ctx));
}

void mlkem_hash_j(uint8_t out[32], const uint8_t z[32], const uint8_t *c,
                  size_t clen) {
  sha3_ctx_t ctx;
  shake256_init(&ctx);
  shake_update(&ctx, z, 32);
  shake_update(&ctx, c, clen);
  shake_xof(&ctx);
  shake_out(&ctx, out, 32);
  mlkem_zeroize(&ctx, sizeof(ctx));
}

void mlkem_prf(uint8_t *out, size_t outlen, const uint8_t s[32], uint8_t b) {
  sha3_ctx_t ctx;
  shake256_init(&ctx);
  shake_update(&ctx, s, 32);
  shake_update(&ctx, &b, 1);
  shake_xof(&ctx);
  shake_out(&ctx, out, outlen);
  mlkem_zeroize(&ctx, sizeof(ctx));
}

void mlkem_xof_absorb(mlkem_xof_ctx *ctx, const uint8_t rho[32], uint8_t b0,
                      uint8_t b1) {
  uint8_t ext[2];
  ext[0] = b0;
  ext[1] = b1;
  shake128_init(ctx);
  shake_update(ctx, rho, 32);
  shake_update(ctx, ext, 2);
  shake_xof(ctx);
}

void mlkem_xof_squeeze(uint8_t *out, size_t outlen, mlkem_xof_ctx *ctx) {
  shake_out(ctx, out, outlen);
}
