/*
 * ct.h - Constant-time helpers and hooks for constant-time testing.
 */
#ifndef MLKEM_CT_H
#define MLKEM_CT_H

#include <stddef.h>
#include <stdint.h>

/*
 * Value barrier: hides a value from the optimizer so it cannot prove that a
 * mask is 0/1 and turn a masked select back into a branch. This defends
 * against "Clangover"-style miscompilations (clang turning the ML-KEM
 * message-to-polynomial mask into a conditional jump).
 */
#if defined(__GNUC__) || defined(__clang__)
static inline uint32_t mlkem_value_barrier_u32(uint32_t x) {
  __asm__("" : "+r"(x));
  return x;
}
static inline uint8_t mlkem_value_barrier_u8(uint8_t x) {
  __asm__("" : "+r"(x));
  return x;
}
#else
extern volatile uint32_t mlkem_ct_opt_blocker_u32;
static inline uint32_t mlkem_value_barrier_u32(uint32_t x) {
  return x ^ mlkem_ct_opt_blocker_u32;
}
static inline uint8_t mlkem_value_barrier_u8(uint8_t x) {
  return (uint8_t)(x ^ (uint8_t)mlkem_ct_opt_blocker_u32);
}
#endif

/*
 * Compare two byte arrays in constant time.
 * Returns 0 if equal, 1 otherwise. Never uses memcmp or an early exit:
 * the differences are OR-ed together and folded into a single bit.
 */
uint8_t mlkem_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len);

/*
 * Constant-time conditional move: if b == 1, copy x into r; if b == 0,
 * leave r unchanged. b must be 0 or 1. Uses a mask, not an if.
 */
void mlkem_ct_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b);

/* Zero memory in a way the compiler cannot remove as a dead store. */
void mlkem_zeroize(void *p, size_t len);

/*
 * Hooks for the Valgrind constant-time check (ct/ct_valgrind.c).
 * Secrets are marked "undefined"; Valgrind then reports any branch or
 * memory index that depends on them. Values that become public by design
 * (e.g. rho, derived from the secret seed d but published in ek) are
 * declassified explicitly.
 */
#ifdef MLKEM_CT_TESTING
#include <valgrind/memcheck.h>
#define MLKEM_CT_POISON(p, n) VALGRIND_MAKE_MEM_UNDEFINED((p), (n))
#define MLKEM_CT_DECLASSIFY(p, n) VALGRIND_MAKE_MEM_DEFINED((p), (n))
#else
#define MLKEM_CT_POISON(p, n) ((void)(p), (void)(n))
#define MLKEM_CT_DECLASSIFY(p, n) ((void)(p), (void)(n))
#endif

#endif /* MLKEM_CT_H */
