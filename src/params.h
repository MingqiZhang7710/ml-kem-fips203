/*
 * params.h - ML-KEM parameters (FIPS 203 Section 8, Table 2).
 *
 * Parameter-set-specific translation units (polyvec.c, kpke.c, kem.c) are
 * compiled once per parameter set with -DMLKEM_K=2, 3 or 4. Every external
 * symbol in those files is prefixed with mlkem512_ / mlkem768_ / mlkem1024_
 * via MLKEM_NS() so all three parameter sets can be linked into one binary.
 */
#ifndef MLKEM_PARAMS_H
#define MLKEM_PARAMS_H

#define MLKEM_N 256
#define MLKEM_Q 3329

#define MLKEM_SYMBYTES 32  /* size of seeds, hashes, shared secret */
#define MLKEM_POLYBYTES 384 /* ByteEncode_12 of one polynomial */

/* Parameter-independent; used by poly.c */
#define MLKEM_ETA2 2

#ifdef MLKEM_K

#if MLKEM_K == 2
#define MLKEM_ETA1 3
#define MLKEM_DU 10
#define MLKEM_DV 4
#define MLKEM_NS(s) mlkem512_##s
#elif MLKEM_K == 3
#define MLKEM_ETA1 2
#define MLKEM_DU 10
#define MLKEM_DV 4
#define MLKEM_NS(s) mlkem768_##s
#elif MLKEM_K == 4
#define MLKEM_ETA1 2
#define MLKEM_DU 11
#define MLKEM_DV 5
#define MLKEM_NS(s) mlkem1024_##s
#else
#error "MLKEM_K must be 2, 3 or 4"
#endif

#define MLKEM_POLYVECBYTES (MLKEM_K * MLKEM_POLYBYTES)

/* K-PKE sizes */
#define MLKEM_PKE_EK_BYTES (MLKEM_POLYVECBYTES + MLKEM_SYMBYTES) /* 384k+32 */
#define MLKEM_PKE_DK_BYTES (MLKEM_POLYVECBYTES)                  /* 384k */
#define MLKEM_CT_U_BYTES (32 * MLKEM_DU * MLKEM_K)
#define MLKEM_CT_V_BYTES (32 * MLKEM_DV)
#define MLKEM_CT_BYTES (MLKEM_CT_U_BYTES + MLKEM_CT_V_BYTES)

/* ML-KEM sizes */
#define MLKEM_EK_BYTES MLKEM_PKE_EK_BYTES
/* dk = dk_pke || ek || H(ek) || z  -> 768k + 96 bytes */
#define MLKEM_DK_BYTES (MLKEM_PKE_DK_BYTES + MLKEM_EK_BYTES + 2 * MLKEM_SYMBYTES)

#endif /* MLKEM_K */

#endif /* MLKEM_PARAMS_H */
