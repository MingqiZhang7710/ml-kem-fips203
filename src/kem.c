/*
 * kem.c - ML-KEM key encapsulation (FIPS 203 Sections 6 and 7,
 * Algorithms 16-21) including the input checks of Section 7.
 *
 * Compiled once per parameter set; the public names are
 * mlkem512_* / mlkem768_* / mlkem1024_* (see include/mlkem.h).
 */
#include <string.h>

#include "mlkem.h"

#include "ct.h"
#include "kpke.h"
#include "params.h"
#include "poly.h"
#include "randombytes.h"
#include "symmetric.h"

/* Offsets inside dk = dk_pke || ek || H(ek) || z */
#define DK_OFF_EK MLKEM_PKE_DK_BYTES
#define DK_OFF_H (DK_OFF_EK + MLKEM_EK_BYTES)
#define DK_OFF_Z (DK_OFF_H + MLKEM_SYMBYTES)

/* Prototypes come from include/mlkem.h (MLKEM_NS(x) == mlkem<P>_x). */

/*
 * Section 7.2, encapsulation key check 2 (modulus check):
 *   test <- ByteEncode_12(ByteDecode_12(ek[0 : 384k])); test == ek[0 : 384k]
 * ByteDecode_12 reduces mod q, so re-encoding differs exactly when some
 * 12-bit value is >= q. (Check 1, the length check, is enforced by the C
 * type of the API.) ek is public, so this may return early.
 */
int MLKEM_NS(check_ek)(const uint8_t ek[MLKEM_EK_BYTES]) {
  uint8_t test[MLKEM_POLYBYTES];
  mlkem_poly p;
  unsigned i;

  for (i = 0; i < MLKEM_K; i++) {
    mlkem_poly_frombytes(&p, ek + i * MLKEM_POLYBYTES);
    mlkem_poly_tobytes(test, &p);
    if (memcmp(test, ek + i * MLKEM_POLYBYTES, MLKEM_POLYBYTES) != 0) {
      return -1;
    }
  }
  return 0;
}

/*
 * Section 7.3, decapsulation key check 3 (hash check):
 *   H(dk[384k : 768k+32]) == dk[768k+32 : 768k+64]
 * Both sides are public (the embedded ek and its hash), so a plain
 * early-exit comparison would also be fine; we use the constant-time one.
 */
int MLKEM_NS(check_dk)(const uint8_t dk[MLKEM_DK_BYTES]) {
  uint8_t h[MLKEM_SYMBYTES];
  uint8_t fail;

  mlkem_hash_h(h, dk + DK_OFF_EK, MLKEM_EK_BYTES);
  fail = mlkem_ct_memcmp(h, dk + DK_OFF_H, MLKEM_SYMBYTES);
  return fail ? -1 : 0;
}

/* Algorithm 16: ML-KEM.KeyGen_internal(d, z) */
int MLKEM_NS(keypair_derand)(uint8_t ek[MLKEM_EK_BYTES], uint8_t dk[MLKEM_DK_BYTES],
                             const uint8_t d[MLKEM_SYMBYTES],
                             const uint8_t z[MLKEM_SYMBYTES]) {
  /* step 1: (ek_pke, dk_pke) <- K-PKE.KeyGen(d) */
  mlkem_kpke_keygen(ek, dk, d);
  /* step 3: dk <- dk_pke || ek || H(ek) || z */
  memcpy(dk + DK_OFF_EK, ek, MLKEM_EK_BYTES);
  mlkem_hash_h(dk + DK_OFF_H, ek, MLKEM_EK_BYTES);
  memcpy(dk + DK_OFF_Z, z, MLKEM_SYMBYTES);
  return 0;
}

/* Algorithm 19: ML-KEM.KeyGen() */
int MLKEM_NS(keypair)(uint8_t ek[MLKEM_EK_BYTES], uint8_t dk[MLKEM_DK_BYTES]) {
  uint8_t dz[2 * MLKEM_SYMBYTES];
  int ret = -1;

  /* steps 1-5: d, z <- B^32; abort if the RNG fails */
  if (mlkem_randombytes(dz, sizeof(dz)) == 0) {
    ret = MLKEM_NS(keypair_derand)(ek, dk, dz, dz + MLKEM_SYMBYTES);
  }
  mlkem_zeroize(dz, sizeof(dz));
  return ret;
}

/* Algorithm 17: ML-KEM.Encaps_internal(ek, m), preceded by the Section 7.2
 * input check (FIPS 203 Algorithm 20 requires it before encapsulating). */
int MLKEM_NS(encaps_derand)(uint8_t c[MLKEM_CT_BYTES], uint8_t K[MLKEM_SYMBYTES],
                            const uint8_t ek[MLKEM_EK_BYTES],
                            const uint8_t m[MLKEM_SYMBYTES]) {
  uint8_t buf[2 * MLKEM_SYMBYTES]; /* m || H(ek) */
  uint8_t kr[2 * MLKEM_SYMBYTES];  /* K || r */

  if (MLKEM_NS(check_ek)(ek) != 0) {
    return -1;
  }

  /* step 1: (K, r) <- G(m || H(ek)) */
  memcpy(buf, m, MLKEM_SYMBYTES);
  mlkem_hash_h(buf + MLKEM_SYMBYTES, ek, MLKEM_EK_BYTES);
  mlkem_hash_g(kr, buf, sizeof(buf));

  /* step 2: c <- K-PKE.Encrypt(ek, m, r) */
  mlkem_kpke_encrypt(c, ek, m, kr + MLKEM_SYMBYTES);

  memcpy(K, kr, MLKEM_SYMBYTES);
  mlkem_zeroize(buf, sizeof(buf));
  mlkem_zeroize(kr, sizeof(kr));
  return 0;
}

/* Algorithm 20: ML-KEM.Encaps(ek) */
int MLKEM_NS(encaps)(uint8_t c[MLKEM_CT_BYTES], uint8_t K[MLKEM_SYMBYTES],
                     const uint8_t ek[MLKEM_EK_BYTES]) {
  uint8_t m[MLKEM_SYMBYTES];
  int ret = -1;

  if (mlkem_randombytes(m, sizeof(m)) == 0) {
    ret = MLKEM_NS(encaps_derand)(c, K, ek, m);
  }
  mlkem_zeroize(m, sizeof(m));
  return ret;
}

/*
 * Algorithm 21: ML-KEM.Decaps(dk, c) = Section 7.3 input checks +
 * Algorithm 18 ML-KEM.Decaps_internal(dk, c).
 *
 * The Fujisaki-Okamoto re-encryption check and the implicit-rejection
 * select are constant time: the ciphertext comparison ORs all byte
 * differences together and the key is selected with a mask, never with
 * memcmp or an if on the secret-dependent result.
 */
int MLKEM_NS(decaps)(uint8_t K[MLKEM_SYMBYTES], const uint8_t c[MLKEM_CT_BYTES],
                     const uint8_t dk[MLKEM_DK_BYTES]) {
  const uint8_t *dk_pke = dk;
  const uint8_t *ek_pke = dk + DK_OFF_EK;
  const uint8_t *h = dk + DK_OFF_H;
  const uint8_t *z = dk + DK_OFF_Z;
  uint8_t buf[2 * MLKEM_SYMBYTES]; /* m' || h */
  uint8_t kr[2 * MLKEM_SYMBYTES];  /* K' || r' */
  uint8_t kbar[MLKEM_SYMBYTES];
  uint8_t cmp[MLKEM_CT_BYTES];
  uint8_t fail;

  /* Section 7.3 hash check (the ciphertext / key type checks are enforced
   * by the fixed-size C API). */
  if (MLKEM_NS(check_dk)(dk) != 0) {
    memset(K, 0, MLKEM_SYMBYTES);
    return -1;
  }

  /* Algorithm 18 step 5: m' <- K-PKE.Decrypt(dk_pke, c) */
  mlkem_kpke_decrypt(buf, dk_pke, c);
  /* step 6: (K', r') <- G(m' || h) */
  memcpy(buf + MLKEM_SYMBYTES, h, MLKEM_SYMBYTES);
  mlkem_hash_g(kr, buf, sizeof(buf));
  /* step 7: K_bar <- J(z || c) */
  mlkem_hash_j(kbar, z, c, MLKEM_CT_BYTES);
  /* step 8: c' <- K-PKE.Encrypt(ek_pke, m', r') */
  mlkem_kpke_encrypt(cmp, ek_pke, buf, kr + MLKEM_SYMBYTES);

  /* steps 9-11: if c != c' then K' <- K_bar   (constant time) */
  fail = mlkem_ct_memcmp(c, cmp, MLKEM_CT_BYTES);
  memcpy(K, kr, MLKEM_SYMBYTES);
  mlkem_ct_cmov(K, kbar, MLKEM_SYMBYTES, fail);

  mlkem_zeroize(buf, sizeof(buf));
  mlkem_zeroize(kr, sizeof(kr));
  mlkem_zeroize(kbar, sizeof(kbar));
  mlkem_zeroize(cmp, sizeof(cmp));
  return 0;
}
