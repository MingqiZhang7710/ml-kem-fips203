/*
 * randombytes.c - Fill a buffer from the operating system's CSPRNG.
 *   Linux:   getrandom(2)
 *   macOS / BSD: getentropy(3)
 *   Windows: BCryptGenRandom (link with bcrypt)
 * Tests and fuzzers do not use this; they call the *_derand functions.
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "randombytes.h"

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>

int mlkem_randombytes(uint8_t *out, size_t len) {
  while (len > 0) {
    ULONG chunk = len > 0x10000000u ? 0x10000000u : (ULONG)len;
    if (!BCRYPT_SUCCESS(BCryptGenRandom(NULL, out, chunk,
                                        BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
      return -1;
    }
    out += chunk;
    len -= chunk;
  }
  return 0;
}

#elif defined(__linux__)
#include <errno.h>
#include <sys/random.h>

int mlkem_randombytes(uint8_t *out, size_t len) {
  while (len > 0) {
    ssize_t n = getrandom(out, len, 0);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return -1;
    }
    out += (size_t)n;
    len -= (size_t)n;
  }
  return 0;
}

#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || \
    defined(__NetBSD__)
#include <unistd.h>
#if defined(__APPLE__)
#include <sys/random.h>
#endif

int mlkem_randombytes(uint8_t *out, size_t len) {
  while (len > 0) {
    size_t chunk = len > 256 ? 256 : len; /* getentropy limit */
    if (getentropy(out, chunk) != 0) {
      return -1;
    }
    out += chunk;
    len -= chunk;
  }
  return 0;
}

#else
#error "No system random number generator available for this platform"
#endif
