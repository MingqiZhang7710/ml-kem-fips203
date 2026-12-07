/*
 * bench.c - Median cycle counts for KeyGen / Encaps / Decaps, optionally
 * side by side with liboqs (build with -DMLKEM_LIBOQS_DIR=...).
 *
 * x86: rdtsc (reference cycles at the TSC frequency). Other CPUs: ns.
 * For stable numbers disable turbo / frequency scaling and pin the process:
 *   taskset -c 2 ./bench
 * Output is a Markdown table you can paste into the README.
 *
 * Usage: bench [iterations=2000]
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "mlkem.h"
#ifdef MLKEM_BENCH_LIBOQS
#include <oqs/oqs.h>
#endif

#if defined(__x86_64__) || defined(__i386__)
#include <x86intrin.h>
static uint64_t ticks(void) { return __rdtsc(); }
static const char *UNIT = "cycles";
#else
static uint64_t ticks(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
static const char *UNIT = "ns";
#endif

static int cmp_u64(const void *a, const void *b) {
  uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
  return (x > y) - (x < y);
}

static uint64_t median(uint64_t *t, size_t n) {
  qsort(t, n, sizeof(*t), cmp_u64);
  return t[n / 2];
}

#define TIME(stmt, out)                                                        \
  do {                                                                         \
    size_t i_;                                                                 \
    for (i_ = 0; i_ < iters; i_++) {                                           \
      uint64_t t0_ = ticks();                                                  \
      stmt;                                                                    \
      t[i_] = ticks() - t0_;                                                   \
    }                                                                          \
    out = median(t, iters);                                                    \
  } while (0)

typedef struct {
  const char *name;
  uint64_t kg, enc, dec;
  uint64_t oqs_kg, oqs_enc, oqs_dec;
} row;

#ifdef MLKEM_BENCH_LIBOQS
#define BENCH_OQS(P, r)                                                        \
  do {                                                                         \
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_##P);                        \
    if (kem) {                                                                 \
      TIME(OQS_KEM_keypair(kem, ek, dk), (r)->oqs_kg);                         \
      TIME(OQS_KEM_encaps(kem, c, k1, ek), (r)->oqs_enc);                      \
      TIME(OQS_KEM_decaps(kem, k2, c, dk), (r)->oqs_dec);                      \
      OQS_KEM_free(kem);                                                       \
    }                                                                          \
  } while (0)
#else
#define BENCH_OQS(P, r) ((void)0)
#endif

#define BENCH(P)                                                               \
  static void bench_##P(row *r, uint64_t *t, size_t iters) {                   \
    static uint8_t ek[MLKEM##P##_EK_BYTES], dk[MLKEM##P##_DK_BYTES];           \
    static uint8_t c[MLKEM##P##_CT_BYTES];                                     \
    uint8_t k1[32], k2[32];                                                    \
    r->name = "ML-KEM-" #P;                                                    \
    TIME(mlkem##P##_keypair(ek, dk), r->kg);                                   \
    TIME(mlkem##P##_encaps(c, k1, ek), r->enc);                                \
    TIME(mlkem##P##_decaps(k2, c, dk), r->dec);                                \
    if (memcmp(k1, k2, 32) != 0) {                                             \
      fprintf(stderr, "bench: shared secrets differ!\n");                      \
      exit(1);                                                                 \
    }                                                                          \
    BENCH_OQS(P, r);                                                           \
  }

BENCH(512)
BENCH(768)
BENCH(1024)

int main(int argc, char **argv) {
  size_t iters = argc > 1 ? (size_t)atol(argv[1]) : 2000;
  uint64_t *t = malloc(iters * sizeof(uint64_t));
  row rows[3];
  int i;
  memset(rows, 0, sizeof(rows));
  if (!t || iters < 10) return 1;

  bench_512(&rows[0], t, iters);
  bench_768(&rows[1], t, iters);
  bench_1024(&rows[2], t, iters);

  printf("Median %s over %zu runs\n\n", UNIT, iters);
#ifdef MLKEM_BENCH_LIBOQS
  printf("| Parameter set | KeyGen | Encaps | Decaps | liboqs KeyGen | liboqs Encaps | liboqs Decaps |\n");
  printf("|---|---:|---:|---:|---:|---:|---:|\n");
  for (i = 0; i < 3; i++) {
    printf("| %s | %llu | %llu | %llu | %llu | %llu | %llu |\n", rows[i].name,
           (unsigned long long)rows[i].kg, (unsigned long long)rows[i].enc,
           (unsigned long long)rows[i].dec, (unsigned long long)rows[i].oqs_kg,
           (unsigned long long)rows[i].oqs_enc, (unsigned long long)rows[i].oqs_dec);
  }
#else
  printf("| Parameter set | KeyGen | Encaps | Decaps |\n|---|---:|---:|---:|\n");
  for (i = 0; i < 3; i++) {
    printf("| %s | %llu | %llu | %llu |\n", rows[i].name, (unsigned long long)rows[i].kg,
           (unsigned long long)rows[i].enc, (unsigned long long)rows[i].dec);
  }
#endif
  free(t);
  return 0;
}
