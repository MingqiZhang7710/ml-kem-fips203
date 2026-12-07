/*
 * fuzz_decaps.c - Fuzz ML-KEM.Decaps with attacker-controlled ciphertexts.
 *
 * A fixed key pair is generated once. Each input is used as the ciphertext
 * (truncated / zero-padded to the ciphertext size) for exactly one Decaps.
 *
 * Oracles (beyond ASan/UBSan/MSan):
 *   - Decaps must succeed (the key is valid);
 *   - for the one honest ciphertext, K must equal the encapsulated key;
 *   - for every other ciphertext, K must equal the implicit-rejection key
 *     J(z || c) (FIPS 203 Algorithm 18 step 10).
 */
#include "fuzz_common.h"
#include "symmetric.h"

static uint8_t ek[EK_BYTES], dk[DK_BYTES], c_ok[CT_BYTES], k_ok[32];
static const uint8_t z_seed[32] = {0x7a};

static void init(void) {
  static int done = 0;
  uint8_t d[32] = {0x42}, m[32] = {0x13};
  if (done) return;
  FZ(keypair_derand)(ek, dk, d, z_seed);
  FZ(encaps_derand)(c_ok, k_ok, ek, m);
  done = 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint8_t c[CT_BYTES], k[32], kbar[32];

  init();
  take(c, sizeof(c), &data, &size);

  FUZZ_ASSERT(FZ(decaps)(k, c, dk) == 0, "decaps failed on a valid dk");
  if (memcmp(c, c_ok, CT_BYTES) == 0) {
    FUZZ_ASSERT(memcmp(k, k_ok, 32) == 0, "honest ciphertext: wrong key");
  } else {
    mlkem_hash_j(kbar, z_seed, c, CT_BYTES);
    FUZZ_ASSERT(memcmp(k, kbar, 32) == 0, "modified ciphertext: not J(z||c)");
  }
  return 0;
}
