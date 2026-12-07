/*
 * randombytes.h - Operating-system CSPRNG.
 */
#ifndef MLKEM_RANDOMBYTES_H
#define MLKEM_RANDOMBYTES_H

#include <stddef.h>
#include <stdint.h>

/* Fill out with len random bytes. Returns 0 on success, -1 on failure. */
int mlkem_randombytes(uint8_t *out, size_t len);

#endif /* MLKEM_RANDOMBYTES_H */
