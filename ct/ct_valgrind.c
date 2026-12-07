/*
 * ct_valgrind.c - Constant-time check with Valgrind memcheck.
 *
 * Idea (Adam Langley's "ctgrind"): mark secret inputs as *uninitialized*.
 * Memcheck then reports every conditional branch and every memory address
 * that depends on them ("Conditional jump or move depends on uninitialised
 * value(s)" / "Use of uninitialised value"). A clean run means no
 * secret-dependent branches or table lookups on this compiler/flags.
 *
 * Limitation: memcheck does not see variable-latency instructions such as
 * division (the KyberSlash issue). See scripts/check_no_div.sh and dudect.
 *
 * Run:  valgrind --error-exitcode=1 --track-origins=yes ./ct_valgrind
 * The library must be built with -DMLKEM_CT_TESTING (CMake target mlkem_ct)
 * so that values that are public by design (rho) are declassified.
 */
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>

#include "mlkem.h"

#define POISON(p, n) VALGRIND_MAKE_MEM_UNDEFINED((p), (n))
#define UNPOISON(p, n) VALGRIND_MAKE_MEM_DEFINED((p), (n))

#define CT_PARAMSET(P)                                                         \
  static void ct_##P(void) {                                                   \
    static uint8_t ek[MLKEM##P##_EK_BYTES], dk[MLKEM##P##_DK_BYTES];           \
    static uint8_t c[MLKEM##P##_CT_BYTES];                                     \
    uint8_t d[32], z[32], m[32], k[32];                                        \
    const size_t pke_dk = MLKEM##P##_DK_BYTES - MLKEM##P##_EK_BYTES - 64;      \
    memset(d, 0x11, 32);                                                       \
    memset(z, 0x22, 32);                                                       \
    memset(m, 0x33, 32);                                                       \
                                                                               \
    /* KeyGen: the seeds d and z are secret */                                 \
    POISON(d, 32);                                                             \
    POISON(z, 32);                                                             \
    mlkem##P##_keypair_derand(ek, dk, d, z);                                   \
    UNPOISON(ek, sizeof(ek)); /* ek is public output */                        \
    UNPOISON(dk, sizeof(dk));                                                  \
                                                                               \
    /* Encaps: the message m is secret; ek is public */                        \
    POISON(m, 32);                                                             \
    mlkem##P##_encaps_derand(c, k, ek, m);                                     \
    UNPOISON(c, sizeof(c));                                                    \
                                                                               \
    /* Decaps: dk_pke (s^) and z are secret; ek, H(ek) and c are public */     \
    POISON(dk, pke_dk);                                                        \
    POISON(dk + MLKEM##P##_DK_BYTES - 32, 32);                                 \
    mlkem##P##_decaps(k, c, dk); /* honest ciphertext */                       \
    c[5] ^= 1;                                                                 \
    mlkem##P##_decaps(k, c, dk); /* implicit-rejection path */                 \
    UNPOISON(k, 32);                                                           \
    UNPOISON(dk, sizeof(dk));                                                  \
    printf("ML-KEM-" #P ": done\n");                                           \
  }

CT_PARAMSET(512)
CT_PARAMSET(768)
CT_PARAMSET(1024)

int main(void) {
  if (!RUNNING_ON_VALGRIND) {
    printf("warning: not running under valgrind; this check does nothing.\n"
           "run: valgrind --error-exitcode=1 --track-origins=yes %s\n",
           "./ct_valgrind");
  }
  ct_512();
  ct_768();
  ct_1024();
  return 0;
}
