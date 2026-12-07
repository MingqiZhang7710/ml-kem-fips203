/*
 * kpke.c - K-PKE component scheme (FIPS 203 Section 5, Algorithms 13-15).
 *
 * Domain conventions: vectors with a hat (t^, s^, y^, A^) live in the NTT
 * domain. Products computed with basemul carry a factor 2^-16, which is
 * cancelled either by poly_tomont (KeyGen) or by invntt_tomont (Encrypt,
 * Decrypt), so all encoded values are in the standard domain.
 */
#include "kpke.h"

#include <string.h>

#include "ct.h"
#include "polyvec.h"
#include "symmetric.h"

/*
 * Build A^ (transposed = 0) or A^T (transposed = 1) from the public seed rho.
 * FIPS 203 Algorithm 13 step 6: A^[i, j] <- SampleNTT(rho || j || i).
 */
static void gen_matrix(mlkem_polyvec a[MLKEM_K], const uint8_t rho[MLKEM_SYMBYTES],
                       int transposed) {
  unsigned i, j;
  for (i = 0; i < MLKEM_K; i++) {
    for (j = 0; j < MLKEM_K; j++) {
      if (transposed) {
        mlkem_poly_sample_ntt(&a[i].vec[j], rho, (uint8_t)i, (uint8_t)j);
      } else {
        mlkem_poly_sample_ntt(&a[i].vec[j], rho, (uint8_t)j, (uint8_t)i);
      }
    }
  }
}

/* Algorithm 13: K-PKE.KeyGen(d) */
void mlkem_kpke_keygen(uint8_t ek[MLKEM_PKE_EK_BYTES], uint8_t dk[MLKEM_PKE_DK_BYTES],
                       const uint8_t d[MLKEM_SYMBYTES]) {
  uint8_t buf[MLKEM_SYMBYTES + 1];
  uint8_t rhosigma[2 * MLKEM_SYMBYTES];
  const uint8_t *rho = rhosigma, *sigma = rhosigma + MLKEM_SYMBYTES;
  mlkem_polyvec a[MLKEM_K], s, e, t;
  uint8_t nonce = 0; /* N */
  unsigned i;

  /* step 1: (rho, sigma) <- G(d || k)  (domain separation by k) */
  memcpy(buf, d, MLKEM_SYMBYTES);
  buf[MLKEM_SYMBYTES] = (uint8_t)MLKEM_K;
  mlkem_hash_g(rhosigma, buf, sizeof(buf));
  /* rho is published in ek, so it is not secret from here on. */
  MLKEM_CT_DECLASSIFY(rhosigma, MLKEM_SYMBYTES);

  /* steps 3-7: A^ */
  gen_matrix(a, rho, 0);

  /* steps 8-11: s[i] <- SamplePolyCBD_eta1(PRF_eta1(sigma, N)) */
  for (i = 0; i < MLKEM_K; i++) {
    mlkem_poly_getnoise(&s.vec[i], sigma, nonce++, MLKEM_ETA1);
  }
  /* steps 12-15: e[i] <- SamplePolyCBD_eta1(PRF_eta1(sigma, N)) */
  for (i = 0; i < MLKEM_K; i++) {
    mlkem_poly_getnoise(&e.vec[i], sigma, nonce++, MLKEM_ETA1);
  }

  /* steps 16-17: s^ <- NTT(s), e^ <- NTT(e) */
  mlkem_polyvec_ntt(&s);
  mlkem_polyvec_ntt(&e);

  /* step 18: t^ <- A^ o s^ + e^ */
  for (i = 0; i < MLKEM_K; i++) {
    mlkem_polyvec_basemul_acc_montgomery(&t.vec[i], &a[i], &s);
    mlkem_poly_tomont(&t.vec[i]);
  }
  mlkem_polyvec_add(&t, &t, &e);
  mlkem_polyvec_reduce(&t);

  /* step 19: ek <- ByteEncode_12(t^) || rho */
  mlkem_polyvec_tobytes(ek, &t);
  memcpy(ek + MLKEM_POLYVECBYTES, rho, MLKEM_SYMBYTES);
  /* step 20: dk <- ByteEncode_12(s^) */
  mlkem_polyvec_tobytes(dk, &s);

  mlkem_zeroize(buf, sizeof(buf));
  mlkem_zeroize(rhosigma, sizeof(rhosigma));
  mlkem_zeroize(&s, sizeof(s));
  mlkem_zeroize(&e, sizeof(e));
}

/* Algorithm 14: K-PKE.Encrypt(ek, m, r) */
void mlkem_kpke_encrypt(uint8_t c[MLKEM_CT_BYTES], const uint8_t ek[MLKEM_PKE_EK_BYTES],
                        const uint8_t m[MLKEM_SYMBYTES], const uint8_t r[MLKEM_SYMBYTES]) {
  mlkem_polyvec at[MLKEM_K], t, y, e1, u;
  mlkem_poly e2, v, mu;
  uint8_t nonce = 0; /* N */
  unsigned i;

  /* steps 2-3: t^ <- ByteDecode_12(ek[0 : 384k]), rho <- ek[384k : 384k+32] */
  mlkem_polyvec_frombytes(&t, ek);
  /* steps 4-8: A^ (we generate its transpose directly for step 19) */
  gen_matrix(at, ek + MLKEM_POLYVECBYTES, 1);

  /* steps 9-12: y[i] <- SamplePolyCBD_eta1(PRF_eta1(r, N)) */
  for (i = 0; i < MLKEM_K; i++) {
    mlkem_poly_getnoise(&y.vec[i], r, nonce++, MLKEM_ETA1);
  }
  /* steps 13-16: e1[i] <- SamplePolyCBD_eta2(PRF_eta2(r, N)) */
  for (i = 0; i < MLKEM_K; i++) {
    mlkem_poly_getnoise(&e1.vec[i], r, nonce++, MLKEM_ETA2);
  }
  /* step 17: e2 <- SamplePolyCBD_eta2(PRF_eta2(r, N)) */
  mlkem_poly_getnoise(&e2, r, nonce, MLKEM_ETA2);

  /* step 18: y^ <- NTT(y) */
  mlkem_polyvec_ntt(&y);

  /* step 19: u <- NTT^-1(A^T o y^) + e1 */
  for (i = 0; i < MLKEM_K; i++) {
    mlkem_polyvec_basemul_acc_montgomery(&u.vec[i], &at[i], &y);
  }
  mlkem_polyvec_invntt_tomont(&u);
  mlkem_polyvec_add(&u, &u, &e1);
  mlkem_polyvec_reduce(&u);

  /* step 20: mu <- Decompress_1(ByteDecode_1(m)) */
  mlkem_poly_frommsg(&mu, m);

  /* step 21: v <- NTT^-1(t^T o y^) + e2 + mu */
  mlkem_polyvec_basemul_acc_montgomery(&v, &t, &y);
  mlkem_poly_invntt_tomont(&v);
  mlkem_poly_add(&v, &v, &e2);
  mlkem_poly_add(&v, &v, &mu);
  mlkem_poly_reduce(&v);

  /* steps 22-23: c1 <- ByteEncode_du(Compress_du(u)),
   *              c2 <- ByteEncode_dv(Compress_dv(v)) */
  mlkem_polyvec_compress_encode(c, &u);
  mlkem_poly_compress_encode(c + MLKEM_CT_U_BYTES, &v, MLKEM_DV);

  mlkem_zeroize(&y, sizeof(y));
  mlkem_zeroize(&e1, sizeof(e1));
  mlkem_zeroize(&e2, sizeof(e2));
  mlkem_zeroize(&mu, sizeof(mu));
  mlkem_zeroize(&u, sizeof(u));
  mlkem_zeroize(&v, sizeof(v));
}

/* Algorithm 15: K-PKE.Decrypt(dk, c) */
void mlkem_kpke_decrypt(uint8_t m[MLKEM_SYMBYTES], const uint8_t dk[MLKEM_PKE_DK_BYTES],
                        const uint8_t c[MLKEM_CT_BYTES]) {
  mlkem_polyvec u, s;
  mlkem_poly v, w;

  /* steps 1-4: u' <- Decompress_du(ByteDecode_du(c1)),
   *            v' <- Decompress_dv(ByteDecode_dv(c2)) */
  mlkem_polyvec_decode_decompress(&u, c);
  mlkem_poly_decode_decompress(&v, c + MLKEM_CT_U_BYTES, MLKEM_DV);

  /* step 5: s^ <- ByteDecode_12(dk) */
  mlkem_polyvec_frombytes(&s, dk);

  /* step 6: w <- v' - NTT^-1(s^T o NTT(u')) */
  mlkem_polyvec_ntt(&u);
  mlkem_polyvec_basemul_acc_montgomery(&w, &s, &u);
  mlkem_poly_invntt_tomont(&w);
  mlkem_poly_sub(&w, &v, &w);
  mlkem_poly_reduce(&w);

  /* step 7: m <- ByteEncode_1(Compress_1(w)) */
  mlkem_poly_tomsg(m, &w);

  mlkem_zeroize(&s, sizeof(s));
  mlkem_zeroize(&w, sizeof(w));
}
