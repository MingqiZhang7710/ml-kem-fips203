/*
 * acvp_cli.c - Line-oriented driver used by run_acvp.py.
 *
 * Reads one command per line on stdin, writes one result line to stdout:
 *   keygen  <P> <d> <z>   ->  <ek> <dk>
 *   encaps  <P> <ek> <m>  ->  <rc> <c> <k>
 *   decaps  <P> <dk> <c>  ->  <rc> <k>
 *   checkek <P> <ek>      ->  <rc>
 *   checkdk <P> <dk>      ->  <rc>
 * <P> is 512, 768 or 1024; all byte strings are hex. rc is 0 (ok),
 * -1 (FIPS 203 input check failed) or -2 (wrong length, i.e. type check).
 */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mlkem.h"

#define MAX_BYTES 4096
#define MAX_LINE (4 * MAX_BYTES * 2 + 64)

typedef struct {
  size_t ek, dk, ct;
  int (*keypair_derand)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *);
  int (*encaps_derand)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *);
  int (*decaps)(uint8_t *, const uint8_t *, const uint8_t *);
  int (*check_ek)(const uint8_t *);
  int (*check_dk)(const uint8_t *);
} paramset;

#define PS(P)                                                                  \
  {MLKEM##P##_EK_BYTES, MLKEM##P##_DK_BYTES, MLKEM##P##_CT_BYTES,              \
   mlkem##P##_keypair_derand, mlkem##P##_encaps_derand, mlkem##P##_decaps,     \
   mlkem##P##_check_ek, mlkem##P##_check_dk}

static const paramset PS512 = PS(512), PS768 = PS(768), PS1024 = PS(1024);

static const paramset *get_ps(const char *s) {
  if (s == NULL) return NULL;
  if (strcmp(s, "512") == 0) return &PS512;
  if (strcmp(s, "768") == 0) return &PS768;
  if (strcmp(s, "1024") == 0) return &PS1024;
  return NULL;
}

static int hexval(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  c = tolower(c);
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

/* Returns number of bytes decoded, or -1 on malformed input. */
static long unhex(uint8_t *out, size_t cap, const char *s) {
  size_t n, i;
  if (s == NULL) return -1;
  n = strlen(s);
  if (n % 2 != 0 || n / 2 > cap) return -1;
  for (i = 0; i < n / 2; i++) {
    int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);
    if (hi < 0 || lo < 0) return -1;
    out[i] = (uint8_t)(hi << 4 | lo);
  }
  return (long)(n / 2);
}

static void puthex(const uint8_t *in, size_t n) {
  size_t i;
  for (i = 0; i < n; i++) printf("%02X", in[i]);
}

static uint8_t a[MAX_BYTES], b[MAX_BYTES], o1[MAX_BYTES], o2[MAX_BYTES];

int main(void) {
  static char line[MAX_LINE];

  while (fgets(line, sizeof(line), stdin) != NULL) {
    char *cmd = strtok(line, " \r\n");
    const paramset *ps = get_ps(strtok(NULL, " \r\n"));
    char *x = strtok(NULL, " \r\n");
    char *y = strtok(NULL, " \r\n");
    long la, lb;

    if (cmd == NULL || ps == NULL) {
      printf("error\n");
      fflush(stdout);
      continue;
    }
    la = unhex(a, sizeof(a), x);
    lb = y ? unhex(b, sizeof(b), y) : 0;
    if (la < 0 || lb < 0) {
      printf("error\n");
    } else if (strcmp(cmd, "keygen") == 0) {
      if (la != 32 || lb != 32) {
        printf("error\n");
      } else {
        ps->keypair_derand(o1, o2, a, b);
        puthex(o1, ps->ek);
        printf(" ");
        puthex(o2, ps->dk);
        printf("\n");
      }
    } else if (strcmp(cmd, "encaps") == 0) {
      if ((size_t)la != ps->ek || lb != 32) {
        printf("-2\n");
      } else {
        int rc = ps->encaps_derand(o1, o2, a, b);
        printf("%d ", rc);
        puthex(o1, ps->ct);
        printf(" ");
        puthex(o2, 32);
        printf("\n");
      }
    } else if (strcmp(cmd, "decaps") == 0) {
      if ((size_t)la != ps->dk || (size_t)lb != ps->ct) {
        printf("-2\n");
      } else {
        int rc = ps->decaps(o1, b, a);
        printf("%d ", rc);
        puthex(o1, 32);
        printf("\n");
      }
    } else if (strcmp(cmd, "checkek") == 0) {
      printf("%d\n", (size_t)la != ps->ek ? -2 : ps->check_ek(a));
    } else if (strcmp(cmd, "checkdk") == 0) {
      printf("%d\n", (size_t)la != ps->dk ? -2 : ps->check_dk(a));
    } else {
      printf("error\n");
    }
    fflush(stdout);
  }
  return 0;
}
