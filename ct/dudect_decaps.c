/*
 * dudect_decaps.c - Statistical timing test of ML-KEM-768 Decaps (dudect).
 *
 * dudect (Reparaz, Balasch, Verbauwhede 2017) times the target on two input
 * classes, interleaved at random, and applies Welch's t-test to the two
 * timing distributions (raw, cropped at several percentiles, and a
 * second-order test). |t| > 10 is reported as a leak.
 *
 * Modes (argv[2]):
 *   valid-vs-random  class 0 = the honest ciphertext (accept path),
 *                    class 1 = uniformly random ciphertexts (implicit
 *                    rejection path). This is the brief's "fixed vs random".
 *   valid-vs-flip    class 1 = honest ciphertext with one random bit
 *                    flipped (rejection with a near-valid ciphertext).
 *   leaky-control    a deliberately NON-constant-time early-exit
 *                    ciphertext comparison (what Decaps would look like
 *                    with "if (c != c') ..." written naively). dudect should flag this one; it shows
 *                    the harness can detect a leak on this machine.
 *
 * Usage: dudect_decaps [seconds=60] [mode=valid-vs-random]
 * Exit status: 1 if leakage is detected, 0 otherwise.
 *
 * Caveats: dudect can only show *evidence of* a leak, never prove its
 * absence; results depend on CPU, compiler, flags and system noise.
 * Pin to one core and close other programs for best results, e.g.
 *   taskset -c 2 ./dudect_decaps 600
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if !(defined(__x86_64__) || defined(__i386__))
#error "dudect uses rdtsc; build this test on x86"
#endif

#define DUDECT_IMPLEMENTATION
#include "dudect.h"

#include "mlkem.h"

#define CT_LEN MLKEM768_CT_BYTES

enum { MODE_RANDOM, MODE_FLIP, MODE_LEAKY };

static int mode = MODE_RANDOM;
static uint8_t ek[MLKEM768_EK_BYTES], dk[MLKEM768_DK_BYTES];
static uint8_t c_ok[CT_LEN], k_ok[32];

/* Classic leaky comparison: returns at the first differing byte, so its
 * running time reveals how long the common prefix is. */
static uint8_t leaky_equal(const uint8_t *a, const uint8_t *b, size_t n) {
  size_t i;
  for (i = 0; i < n; i++) {
    if (((const volatile uint8_t *)a)[i] != b[i]) return 0;
  }
  return 1;
}

uint8_t do_one_computation(uint8_t *data) {
  uint8_t k[32];
  if (mode == MODE_LEAKY) {
    return leaky_equal(data, c_ok, CT_LEN);
  }
  mlkem768_decaps(k, data, dk);
  return k[0];
}

void prepare_inputs(dudect_config_t *c, uint8_t *input_data, uint8_t *classes) {
  size_t i;
  randombytes(input_data, c->number_measurements * c->chunk_size);
  for (i = 0; i < c->number_measurements; i++) {
    uint8_t *x = input_data + i * c->chunk_size;
    classes[i] = randombit();
    if (classes[i] == 0) {
      memcpy(x, c_ok, CT_LEN); /* fixed class */
    } else if (mode == MODE_FLIP) {
      uint16_t r;
      memcpy(x, c_ok, CT_LEN);
      randombytes((uint8_t *)&r, sizeof(r));
      x[r % CT_LEN] ^= (uint8_t)(1u << (r >> 13));
    }
    /* MODE_RANDOM / MODE_LEAKY: class 1 stays uniformly random */
  }
}

int main(int argc, char **argv) {
  double seconds = argc > 1 ? atof(argv[1]) : 60.0;
  const char *m = argc > 2 ? argv[2] : "valid-vs-random";
  uint8_t d[32], z[32], msg[32];
  dudect_config_t config = {.chunk_size = CT_LEN, .number_measurements = 2000};
  dudect_ctx_t ctx;
  dudect_state_t state = DUDECT_NO_LEAKAGE_EVIDENCE_YET;
  time_t start = time(NULL);

  if (strcmp(m, "valid-vs-flip") == 0) mode = MODE_FLIP;
  else if (strcmp(m, "leaky-control") == 0) mode = MODE_LEAKY;
  else if (strcmp(m, "valid-vs-random") != 0) {
    fprintf(stderr, "unknown mode %s\n", m);
    return 2;
  }

  randombytes(d, 32);
  randombytes(z, 32);
  randombytes(msg, 32);
  mlkem768_keypair_derand(ek, dk, d, z);
  mlkem768_encaps_derand(c_ok, k_ok, ek, msg);

  printf("dudect: ML-KEM-768 Decaps, mode=%s, budget=%.0fs\n", m, seconds);
  dudect_init(&ctx, &config);
  while (state == DUDECT_NO_LEAKAGE_EVIDENCE_YET && difftime(time(NULL), start) < seconds) {
    state = dudect_main(&ctx);
  }
  dudect_free(&ctx);

  if (state == DUDECT_LEAKAGE_FOUND) {
    printf("RESULT: leakage detected (mode=%s)\n", m);
    return 1;
  }
  printf("RESULT: no leakage detected within %.0fs (mode=%s)\n", seconds, m);
  return 0;
}
