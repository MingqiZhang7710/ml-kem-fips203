/*
 * test_unit.c - Unit tests for the arithmetic and encoding layers.
 * Several tests are exhaustive over their whole input domain.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ct.h"
#include "ntt.h"
#include "params.h"
#include "poly.h"
#include "reduce.h"

static int failures = 0;

#define CHECK(cond, ...)                                                       \
  do {                                                                         \
    if (!(cond)) {                                                             \
      failures++;                                                              \
      printf("FAIL %s:%d: ", __FILE__, __LINE__);                              \
      printf(__VA_ARGS__);                                                     \
      printf("\n");                                                            \
    }                                                                          \
  } while (0)

/* Deterministic xorshift64* PRNG for reproducible tests. */
static uint64_t rng_state = 0x9E3779B97F4A7C15ull;
static uint64_t rng(void) {
  rng_state ^= rng_state >> 12;
  rng_state ^= rng_state << 25;
  rng_state ^= rng_state >> 27;
  return rng_state * 2685821657736338717ull;
}
static int16_t rand_mod_q(void) { return (int16_t)(rng() % MLKEM_Q); }

static int32_t mod_q(int64_t a) {
  int64_t r = a % MLKEM_Q;
  return (int32_t)(r < 0 ? r + MLKEM_Q : r);
}

static const unsigned DS[] = {1, 4, 5, 10, 11};

static void test_compress_exhaustive(void) {
  unsigned di, x, y;
  for (di = 0; di < sizeof(DS) / sizeof(DS[0]); di++) {
    unsigned d = DS[di];
    for (x = 0; x < MLKEM_Q; x++) {
      /* reference uses division - fine in a test, never in the library */
      uint32_t expect = (((uint32_t)x << (d + 1)) + MLKEM_Q) / (2 * MLKEM_Q);
      expect &= (1u << d) - 1;
      CHECK(mlkem_compress((uint16_t)x, d) == expect, "compress d=%u x=%u", d, x);
    }
    for (y = 0; y < (1u << d); y++) {
      uint32_t expect = (2 * y * MLKEM_Q + (1u << d)) >> (d + 1);
      CHECK(mlkem_decompress((uint16_t)y, d) == expect, "decompress d=%u y=%u", d, y);
      /* FIPS 203 4.2.1: Compress_d(Decompress_d(y)) = y for d < 12 */
      CHECK(mlkem_compress(mlkem_decompress((uint16_t)y, d), d) == y,
            "compress(decompress) d=%u y=%u", d, y);
    }
  }
}

static void test_barrett_exhaustive(void) {
  int32_t a;
  for (a = -32768; a <= 32767; a++) {
    int16_t r = mlkem_barrett_reduce((int16_t)a);
    CHECK(mod_q(r) == mod_q(a), "barrett congruence a=%d", a);
    CHECK(r >= -(MLKEM_Q - 1) / 2 && r <= (MLKEM_Q - 1) / 2, "barrett range a=%d r=%d", a, r);
  }
}

static void test_montgomery(void) {
  int64_t a;
  const int64_t bound = (int64_t)MLKEM_Q << 15;
  for (a = -bound; a < bound; a += 997) {
    int16_t r = mlkem_montgomery_reduce((int32_t)a);
    CHECK(mod_q((int64_t)r * 65536) == mod_q(a), "montgomery congruence a=%lld", (long long)a);
    CHECK(r > -MLKEM_Q && r < MLKEM_Q, "montgomery range a=%lld", (long long)a);
  }
}

static void test_to_unsigned(void) {
  int a;
  for (a = -MLKEM_Q + 1; a < MLKEM_Q; a++) {
    uint16_t u = mlkem_to_unsigned((int16_t)a);
    CHECK(u < MLKEM_Q && (int32_t)u == mod_q(a), "to_unsigned a=%d", a);
  }
}

/* schoolbook multiplication in Z_q[X]/(X^256 + 1) */
static void schoolbook(int32_t c[MLKEM_N], const mlkem_poly *a, const mlkem_poly *b) {
  int64_t acc[MLKEM_N] = {0};
  int i, j;
  for (i = 0; i < MLKEM_N; i++) {
    for (j = 0; j < MLKEM_N; j++) {
      int64_t p = (int64_t)a->coeffs[i] * b->coeffs[j];
      if (i + j < MLKEM_N) acc[i + j] += p;
      else acc[i + j - MLKEM_N] -= p; /* X^256 = -1 */
    }
  }
  for (i = 0; i < MLKEM_N; i++) c[i] = mod_q(acc[i]);
}

static void test_ntt_multiplication(void) {
  int iter, i;
  for (iter = 0; iter < 200; iter++) {
    mlkem_poly a, b, ah, bh, ch;
    int32_t expect[MLKEM_N];
    for (i = 0; i < MLKEM_N; i++) {
      /* inputs in (-q, q) as the library allows */
      a.coeffs[i] = (int16_t)(rand_mod_q() - (int16_t)(rng() & 1) * MLKEM_Q / 2);
      b.coeffs[i] = (int16_t)(rand_mod_q() - (int16_t)(rng() & 1) * MLKEM_Q / 2);
    }
    schoolbook(expect, &a, &b);
    ah = a;
    bh = b;
    mlkem_poly_ntt(&ah);
    mlkem_poly_ntt(&bh);
    mlkem_poly_basemul_montgomery(&ch, &ah, &bh); /* * 2^-16 */
    mlkem_poly_invntt_tomont(&ch);                /* * 2^16  */
    for (i = 0; i < MLKEM_N; i++) {
      CHECK(mod_q(ch.coeffs[i]) == expect[i], "ntt mul iter=%d i=%d", iter, i);
      CHECK(ch.coeffs[i] > -MLKEM_Q && ch.coeffs[i] < MLKEM_Q, "invntt bound");
    }
  }
}

static void test_ntt_roundtrip(void) {
  int iter, i;
  for (iter = 0; iter < 200; iter++) {
    mlkem_poly a, t;
    for (i = 0; i < MLKEM_N; i++) a.coeffs[i] = rand_mod_q();
    t = a;
    mlkem_poly_ntt(&t);
    mlkem_poly_invntt_tomont(&t); /* = a * 2^16 */
    for (i = 0; i < MLKEM_N; i++) {
      int16_t back = mlkem_montgomery_reduce(t.coeffs[i]); /* * 2^-16 */
      CHECK(mod_q(back) == a.coeffs[i], "ntt roundtrip i=%d", i);
    }
  }
}

static void test_bytecode12(void) {
  int iter, i;
  uint8_t buf[MLKEM_POLYBYTES], buf2[MLKEM_POLYBYTES];
  for (iter = 0; iter < 100; iter++) {
    mlkem_poly a, b;
    for (i = 0; i < MLKEM_N; i++) a.coeffs[i] = rand_mod_q();
    mlkem_poly_tobytes(buf, &a);
    mlkem_poly_frombytes(&b, buf);
    CHECK(memcmp(a.coeffs, b.coeffs, sizeof(a.coeffs)) == 0, "bytecode12 roundtrip");
  }
  /* ByteDecode_12 reduces 12-bit values >= q mod q */
  for (i = 0; i < MLKEM_POLYBYTES; i++) buf[i] = (uint8_t)rng();
  {
    mlkem_poly b;
    mlkem_poly_frombytes(&b, buf);
    for (i = 0; i < MLKEM_N; i++) {
      unsigned raw = (i & 1) ? (unsigned)(buf[3 * (i / 2) + 1] >> 4) | ((unsigned)buf[3 * (i / 2) + 2] << 4)
                             : (unsigned)buf[3 * (i / 2)] | (((unsigned)buf[3 * (i / 2) + 1] & 0xf) << 8);
      CHECK(b.coeffs[i] == (int16_t)(raw % MLKEM_Q), "bytedecode12 mod q i=%d", i);
    }
    mlkem_poly_tobytes(buf2, &b);
  }
}

static void test_compress_encode(void) {
  unsigned di;
  int iter, i;
  uint8_t buf[32 * 12];
  for (di = 0; di < sizeof(DS) / sizeof(DS[0]); di++) {
    unsigned d = DS[di];
    for (iter = 0; iter < 50; iter++) {
      mlkem_poly a, b;
      for (i = 0; i < MLKEM_N; i++) a.coeffs[i] = rand_mod_q();
      mlkem_poly_compress_encode(buf, &a, d);
      mlkem_poly_decode_decompress(&b, buf, d);
      for (i = 0; i < MLKEM_N; i++) {
        uint16_t c = mlkem_compress((uint16_t)a.coeffs[i], d);
        CHECK(b.coeffs[i] == (int16_t)mlkem_decompress(c, d), "compress_encode d=%u", d);
      }
    }
  }
}

static void test_msg(void) {
  int iter, i;
  uint8_t m[32], m2[32];
  for (iter = 0; iter < 100; iter++) {
    mlkem_poly p;
    for (i = 0; i < 32; i++) m[i] = (uint8_t)rng();
    mlkem_poly_frommsg(&p, m);
    for (i = 0; i < MLKEM_N; i++) {
      int bit = (m[i / 8] >> (i % 8)) & 1;
      CHECK(p.coeffs[i] == (bit ? 1665 : 0), "frommsg i=%d", i);
      /* add noise well inside the decoding radius */
      p.coeffs[i] = (int16_t)(p.coeffs[i] + (int16_t)(rng() % 1600) - 800);
    }
    mlkem_poly_tomsg(m2, &p);
    CHECK(memcmp(m, m2, 32) == 0, "msg roundtrip with noise");
  }
}

static void test_cbd(void) {
  uint8_t buf[192];
  unsigned eta;
  int i, iter;
  for (eta = 2; eta <= 3; eta++) {
    long hist[7] = {0};
    for (iter = 0; iter < 400; iter++) {
      mlkem_poly p;
      for (i = 0; i < 192; i++) buf[i] = (uint8_t)rng();
      mlkem_poly_cbd(&p, buf, eta);
      for (i = 0; i < MLKEM_N; i++) {
        CHECK(p.coeffs[i] >= -(int)eta && p.coeffs[i] <= (int)eta, "cbd range");
        if (p.coeffs[i] >= -3 && p.coeffs[i] <= 3) hist[p.coeffs[i] + 3]++;
      }
    }
    /* binomial: P(0) = C(2eta, eta) / 4^eta  (eta=2: 0.375, eta=3: 0.3125) */
    {
      double p0 = (double)hist[3] / (400.0 * MLKEM_N);
      double want = eta == 2 ? 0.375 : 0.3125;
      CHECK(p0 > want - 0.01 && p0 < want + 0.01, "cbd distribution eta=%u p0=%f", eta, p0);
    }
  }
  /* specific: all-ones input gives x = y = eta -> 0 */
  memset(buf, 0xff, sizeof(buf));
  {
    mlkem_poly p;
    mlkem_poly_cbd(&p, buf, 2);
    for (i = 0; i < MLKEM_N; i++) CHECK(p.coeffs[i] == 0, "cbd all-ones");
  }
}

static void test_sample_ntt(void) {
  uint8_t rho[32];
  int i, iter;
  for (iter = 0; iter < 50; iter++) {
    mlkem_poly p;
    for (i = 0; i < 32; i++) rho[i] = (uint8_t)rng();
    mlkem_poly_sample_ntt(&p, rho, (uint8_t)iter, (uint8_t)(iter + 1));
    for (i = 0; i < MLKEM_N; i++) CHECK(p.coeffs[i] >= 0 && p.coeffs[i] < MLKEM_Q, "sample_ntt range");
  }
}

static void test_ct_helpers(void) {
  uint8_t a[64], b[64], r[64];
  int i;
  for (i = 0; i < 64; i++) a[i] = b[i] = (uint8_t)rng();
  CHECK(mlkem_ct_memcmp(a, b, 64) == 0, "ct_memcmp equal");
  for (i = 0; i < 64; i++) {
    b[i] ^= (uint8_t)(1u << (i % 8));
    CHECK(mlkem_ct_memcmp(a, b, 64) == 1, "ct_memcmp diff at %d", i);
    b[i] = a[i];
  }
  memset(r, 0x11, 64);
  mlkem_ct_cmov(r, a, 64, 0);
  for (i = 0; i < 64; i++) CHECK(r[i] == 0x11, "cmov b=0");
  mlkem_ct_cmov(r, a, 64, 1);
  CHECK(memcmp(r, a, 64) == 0, "cmov b=1");
}

int main(void) {
  test_compress_exhaustive();
  test_barrett_exhaustive();
  test_montgomery();
  test_to_unsigned();
  test_ntt_multiplication();
  test_ntt_roundtrip();
  test_bytecode12();
  test_compress_encode();
  test_msg();
  test_cbd();
  test_sample_ntt();
  test_ct_helpers();
  if (failures) {
    printf("test_unit: %d failure(s)\n", failures);
    return 1;
  }
  printf("test_unit: all tests passed\n");
  return 0;
}
