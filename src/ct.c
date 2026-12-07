/*
 * ct.c - Constant-time comparison, selection and zeroization.
 */
#include "ct.h"

#include <string.h>

#if !(defined(__GNUC__) || defined(__clang__))
volatile uint32_t mlkem_ct_opt_blocker_u32 = 0;
#endif

uint8_t mlkem_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len) {
  uint8_t diff = 0;
  size_t i;

  for (i = 0; i < len; i++) {
    diff |= (uint8_t)(a[i] ^ b[i]);
  }
  /* diff != 0  ->  1, diff == 0 -> 0, without a comparison:
   * (0 - diff) has its top bit set iff diff > 0 (diff < 2^8). */
  return (uint8_t)((uint32_t)(-(int32_t)mlkem_value_barrier_u8(diff)) >> 31);
}

void mlkem_ct_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b) {
  size_t i;
  /* b = 1 -> mask = 0xff, b = 0 -> mask = 0x00 */
  const uint8_t mask = (uint8_t)(-(int8_t)mlkem_value_barrier_u8(b));

  for (i = 0; i < len; i++) {
    r[i] ^= (uint8_t)(mask & (r[i] ^ x[i]));
  }
}

void mlkem_zeroize(void *p, size_t len) {
  /* Calling memset through a volatile function pointer prevents the
   * compiler from eliding the store as dead. */
  static void *(*const volatile memset_v)(void *, int, size_t) = memset;
  memset_v(p, 0, len);
}
