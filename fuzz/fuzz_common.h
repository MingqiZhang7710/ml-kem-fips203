/*
 * fuzz_common.h - Parameter-set plumbing shared by the fuzz harnesses.
 * Each harness is compiled three times with MLKEM_FUZZ_P = 512, 768, 1024.
 */
#ifndef MLKEM_FUZZ_COMMON_H
#define MLKEM_FUZZ_COMMON_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mlkem.h"

#ifndef MLKEM_FUZZ_P
#define MLKEM_FUZZ_P 768
#endif

#define FZ_CAT_(a, b, c) a##b##c
#define FZ_CAT(a, b, c) FZ_CAT_(a, b, c)
#define FZ(fn) FZ_CAT(mlkem, MLKEM_FUZZ_P, _##fn)          /* mlkem768_fn  */
#define FZ_SIZE(s) FZ_CAT(MLKEM, MLKEM_FUZZ_P, _##s##_BYTES) /* MLKEM768_EK_BYTES */

#define EK_BYTES FZ_SIZE(EK)
#define DK_BYTES FZ_SIZE(DK)
#define CT_BYTES FZ_SIZE(CT)
#define PKE_DK_BYTES (DK_BYTES - EK_BYTES - 64) /* 384k */
#define POLYVEC_BYTES (EK_BYTES - 32)           /* 384k */

/* Oracle failure: abort so libFuzzer / AFL++ records a crash. */
#define FUZZ_ASSERT(cond, msg)                                                 \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "oracle violation (ML-KEM-%d): %s\n", MLKEM_FUZZ_P, msg); \
      abort();                                                                 \
    }                                                                          \
  } while (0)

/* Copy up to n bytes of fuzz input into out, zero-padding the rest. */
static inline void take(uint8_t *out, size_t n, const uint8_t **data, size_t *size) {
  size_t k = *size < n ? *size : n;
  memset(out, 0, n);
  if (k) memcpy(out, *data, k);
  *data += k;
  *size -= k;
}

/* Independent reimplementation of the FIPS 203 7.2 modulus check: every
 * 12-bit little-endian value in ek[0 : 384k] must be < q. */
static inline int ref_ek_valid(const uint8_t *ek) {
  size_t i;
  for (i = 0; i < POLYVEC_BYTES; i += 3) {
    unsigned a = ek[i] | ((unsigned)(ek[i + 1] & 0x0f) << 8);
    unsigned b = (unsigned)(ek[i + 1] >> 4) | ((unsigned)ek[i + 2] << 4);
    if (a >= 3329 || b >= 3329) return 0;
  }
  return 1;
}

#endif /* MLKEM_FUZZ_COMMON_H */
