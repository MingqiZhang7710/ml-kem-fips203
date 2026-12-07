/*
 * polyvec.h - Vectors of k polynomials (parameter-set specific).
 */
#ifndef MLKEM_POLYVEC_H
#define MLKEM_POLYVEC_H

#include <stdint.h>

#include "params.h"
#include "poly.h"

typedef struct {
  mlkem_poly vec[MLKEM_K];
} mlkem_polyvec;

#define mlkem_polyvec_tobytes MLKEM_NS(polyvec_tobytes)
#define mlkem_polyvec_frombytes MLKEM_NS(polyvec_frombytes)
#define mlkem_polyvec_compress_encode MLKEM_NS(polyvec_compress_encode)
#define mlkem_polyvec_decode_decompress MLKEM_NS(polyvec_decode_decompress)
#define mlkem_polyvec_ntt MLKEM_NS(polyvec_ntt)
#define mlkem_polyvec_invntt_tomont MLKEM_NS(polyvec_invntt_tomont)
#define mlkem_polyvec_basemul_acc_montgomery MLKEM_NS(polyvec_basemul_acc_montgomery)
#define mlkem_polyvec_reduce MLKEM_NS(polyvec_reduce)
#define mlkem_polyvec_add MLKEM_NS(polyvec_add)

/* ByteEncode_12 / ByteDecode_12 applied to each component (384k bytes). */
void mlkem_polyvec_tobytes(uint8_t r[MLKEM_POLYVECBYTES], const mlkem_polyvec *a);
void mlkem_polyvec_frombytes(mlkem_polyvec *r, const uint8_t a[MLKEM_POLYVECBYTES]);

/* ByteEncode_du(Compress_du(u)) and its inverse (32*du*k bytes). */
void mlkem_polyvec_compress_encode(uint8_t r[MLKEM_CT_U_BYTES], const mlkem_polyvec *a);
void mlkem_polyvec_decode_decompress(mlkem_polyvec *r, const uint8_t a[MLKEM_CT_U_BYTES]);

void mlkem_polyvec_ntt(mlkem_polyvec *r);
void mlkem_polyvec_invntt_tomont(mlkem_polyvec *r);

/* r = sum_i a[i] o b[i] in the NTT domain (inner product), times 2^-16. */
void mlkem_polyvec_basemul_acc_montgomery(mlkem_poly *r, const mlkem_polyvec *a,
                                          const mlkem_polyvec *b);
void mlkem_polyvec_reduce(mlkem_polyvec *r);
void mlkem_polyvec_add(mlkem_polyvec *r, const mlkem_polyvec *a, const mlkem_polyvec *b);

#endif /* MLKEM_POLYVEC_H */
