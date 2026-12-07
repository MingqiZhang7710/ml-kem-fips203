/*
 * polyvec.c - Operations on vectors of k polynomials.
 */
#include "polyvec.h"

void mlkem_polyvec_tobytes(uint8_t r[MLKEM_POLYVECBYTES], const mlkem_polyvec *a) {
  unsigned i;
  for (i = 0; i < MLKEM_K; i++) {
    mlkem_poly_tobytes(r + i * MLKEM_POLYBYTES, &a->vec[i]);
  }
}

void mlkem_polyvec_frombytes(mlkem_polyvec *r, const uint8_t a[MLKEM_POLYVECBYTES]) {
  unsigned i;
  for (i = 0; i < MLKEM_K; i++) {
    mlkem_poly_frombytes(&r->vec[i], a + i * MLKEM_POLYBYTES);
  }
}

void mlkem_polyvec_compress_encode(uint8_t r[MLKEM_CT_U_BYTES], const mlkem_polyvec *a) {
  unsigned i;
  for (i = 0; i < MLKEM_K; i++) {
    mlkem_poly_compress_encode(r + i * 32 * MLKEM_DU, &a->vec[i], MLKEM_DU);
  }
}

void mlkem_polyvec_decode_decompress(mlkem_polyvec *r, const uint8_t a[MLKEM_CT_U_BYTES]) {
  unsigned i;
  for (i = 0; i < MLKEM_K; i++) {
    mlkem_poly_decode_decompress(&r->vec[i], a + i * 32 * MLKEM_DU, MLKEM_DU);
  }
}

void mlkem_polyvec_ntt(mlkem_polyvec *r) {
  unsigned i;
  for (i = 0; i < MLKEM_K; i++) {
    mlkem_poly_ntt(&r->vec[i]);
  }
}

void mlkem_polyvec_invntt_tomont(mlkem_polyvec *r) {
  unsigned i;
  for (i = 0; i < MLKEM_K; i++) {
    mlkem_poly_invntt_tomont(&r->vec[i]);
  }
}

void mlkem_polyvec_basemul_acc_montgomery(mlkem_poly *r, const mlkem_polyvec *a,
                                          const mlkem_polyvec *b) {
  unsigned i;
  mlkem_poly t;

  mlkem_poly_basemul_montgomery(r, &a->vec[0], &b->vec[0]);
  for (i = 1; i < MLKEM_K; i++) {
    mlkem_poly_basemul_montgomery(&t, &a->vec[i], &b->vec[i]);
    mlkem_poly_add(r, r, &t);
  }
  mlkem_poly_reduce(r);
}

void mlkem_polyvec_reduce(mlkem_polyvec *r) {
  unsigned i;
  for (i = 0; i < MLKEM_K; i++) {
    mlkem_poly_reduce(&r->vec[i]);
  }
}

void mlkem_polyvec_add(mlkem_polyvec *r, const mlkem_polyvec *a, const mlkem_polyvec *b) {
  unsigned i;
  for (i = 0; i < MLKEM_K; i++) {
    mlkem_poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
  }
}
