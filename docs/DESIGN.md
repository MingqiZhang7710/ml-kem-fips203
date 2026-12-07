# Design notes

This document explains how the implementation maps onto FIPS 203, which
side-channel and robustness decisions were made, and how each one is tested.

## 1. Layering

```
include/mlkem.h        public API (mlkem512_*, mlkem768_*, mlkem1024_*)
src/kem.c              ML-KEM: Algorithms 16-21, input checks (Section 7)
src/kpke.c             K-PKE: Algorithms 13-15
src/polyvec.c          vectors of k polynomials
src/poly.c             Algorithms 5-8, 11, Compress/Decompress
src/ntt.c              Algorithms 9, 10, 12 and the twiddle table
src/reduce.h           Montgomery and Barrett reduction (inline)
src/symmetric.c        H, J, G, PRF, XOF on top of SHA-3 (Section 4.1)
src/ct.c               constant-time compare / select / zeroize
src/randombytes.c      OS CSPRNG (getrandom, getentropy, BCryptGenRandom)
third_party/tiny_sha3  FIPS 202 (Keccak)
```

Parameter sets are selected at compile time. `polyvec.c`, `kpke.c` and
`kem.c` are compiled three times with `-DMLKEM_K=2/3/4`; `MLKEM_NS()` in
`src/params.h` prefixes every symbol (`mlkem768_kpke_encrypt`, ...) so all
three sets link into one library. Everything else is parameter-independent
and compiled once; functions that depend on `d` or `eta` take them as
arguments, which mirrors the spec's `ByteEncode_d` / `SamplePolyCBD_eta`.

## 2. FIPS 203 algorithm map

| FIPS 203 | Function | File |
|---|---|---|
| 4.1 H, J, G, PRF, XOF | `mlkem_hash_h/j/g`, `mlkem_prf`, `mlkem_xof_*` | `symmetric.c` |
| Alg. 3/4 BitsToBytes / BytesToBits | folded into `byte_encode` / `byte_decode`, `get_bit` | `poly.c` |
| Alg. 5 ByteEncode_d | `byte_encode`, `mlkem_poly_tobytes`, `mlkem_poly_compress_encode` | `poly.c` |
| Alg. 6 ByteDecode_d | `byte_decode`, `mlkem_poly_frombytes`, `mlkem_poly_decode_decompress` | `poly.c` |
| Eq. 4.7 / 4.8 Compress_d / Decompress_d | `mlkem_compress`, `mlkem_decompress` | `poly.c` |
| Alg. 7 SampleNTT | `mlkem_poly_sample_ntt` | `poly.c` |
| Alg. 8 SamplePolyCBD_eta | `mlkem_poly_cbd`, `mlkem_poly_getnoise` | `poly.c` |
| Alg. 9 NTT | `mlkem_ntt` | `ntt.c` |
| Alg. 10 NTT^-1 | `mlkem_invntt_tomont` | `ntt.c` |
| Alg. 11 MultiplyNTTs | `mlkem_poly_basemul_montgomery` | `poly.c` |
| Alg. 12 BaseCaseMultiply | `mlkem_basemul` | `ntt.c` |
| Alg. 13 K-PKE.KeyGen | `mlkem_kpke_keygen` | `kpke.c` |
| Alg. 14 K-PKE.Encrypt | `mlkem_kpke_encrypt` | `kpke.c` |
| Alg. 15 K-PKE.Decrypt | `mlkem_kpke_decrypt` | `kpke.c` |
| Alg. 16 ML-KEM.KeyGen_internal | `mlkem<P>_keypair_derand` | `kem.c` |
| Alg. 17 ML-KEM.Encaps_internal | `mlkem<P>_encaps_derand` | `kem.c` |
| Alg. 18 ML-KEM.Decaps_internal | body of `mlkem<P>_decaps` | `kem.c` |
| Alg. 19 / 20 / 21 KeyGen / Encaps / Decaps | `mlkem<P>_keypair` / `_encaps` / `_decaps` | `kem.c` |
| 7.2 encapsulation key check | `mlkem<P>_check_ek` (also called by Encaps) | `kem.c` |
| 7.3 decapsulation key check | `mlkem<P>_check_dk` (also called by Decaps) | `kem.c` |

Each function's comments cite the algorithm number and step numbers.

## 3. Arithmetic

* Coefficients are `int16_t`. Products go through **Montgomery reduction**
  (`a * 2^-16 mod q`), so the NTT twiddles are stored pre-multiplied by
  `2^16` (`scripts/gen_zetas.py` generates the table; a unit test checks
  NTT-based multiplication against schoolbook multiplication).
* **Barrett reduction** brings sums back to the centered range
  `[-(q-1)/2, (q-1)/2]`. Both reductions are branch-free and division-free;
  their exact output ranges are checked exhaustively (`test_unit.c`).
* Domain bookkeeping: `basemul` leaves a factor `2^-16`; KeyGen cancels it
  with `poly_tomont`, Encrypt/Decrypt cancel it inside `invntt_tomont`
  (which multiplies by `2^32/128` instead of `1/128`).
* Bounds: NTT inputs are `< q` in absolute value, outputs `< 8q`, which
  fits `int16_t`; the vector inner product of k <= 4 basemul results stays
  `< 8q` before its final Barrett reduction.

## 4. Side-channel decisions

| Risk | What the code does | How it is tested |
|---|---|---|
| **KyberSlash** (2024): `Compress` written as `x / q` compiles to a variable-latency `div` on some compilers/flags and leaks the message | `mlkem_compress` computes `floor((x*2^d + q/2) / q)` as `(n * 20642679) >> 36`; exact for every input (proved by an exhaustive unit test) | `scripts/check_no_div.sh` scans the compiled library for `div/idiv/udiv/sdiv` in every CI optimization level. A deliberately reintroduced `/ q` is caught at `-Os` (gcc keeps the `div` there, but optimizes it away at `-O2`, which is exactly why the matrix includes `-Os`). |
| FO re-encryption check: comparing `c` and `c'` with `memcmp` / `if` leaks where they differ | `mlkem_ct_memcmp` ORs all byte differences and folds them into one bit; `mlkem_ct_cmov` selects `K'` or `K_bar` with a mask | Valgrind run with `dk` and `z` marked undefined; dudect fixed-vs-random and fixed-vs-bit-flip ciphertext classes; a negative control (`if (fail) memcpy(...)`) is flagged by Valgrind |
| **Clangover** (2024): clang turned the message-bit-to-mask code in `poly_frommsg` into a branch | value barrier (`__asm__("" : "+r"(x))`) on the bit before turning it into a mask; same for the `cmov` mask | Valgrind on clang -O2/-O3/-Os builds |
| Secret-dependent table lookups / loop bounds | CBD sampling uses bit arithmetic only; byte encode/decode loops depend only on `d` | Valgrind (memcheck also reports secret-dependent addresses) |
| Rejection sampling in `SampleNTT` has a variable loop count | input is derived from the public seed `rho` only; in KeyGen `rho` is explicitly declassified after `G(d‖k)` | documented; Valgrind run declassifies `rho` |
| Secrets left in memory | `mlkem_zeroize` (memset through a volatile function pointer) on seeds, noise vectors, `m'`, `K'`, `K_bar`, `c'` and hash contexts | code review |

Limitations: Valgrind does not model variable-time instructions, which is why
the division scan exists; dudect shows only the absence of *detected* leakage
on the tested machine. This is not a formal verification.

## 5. Input validation (FIPS 203 Section 7)

* **Encaps** runs the modulus check: `ByteEncode_12(ByteDecode_12(ek))` must
  equal `ek`. Since `ByteDecode_12` reduces mod q, this rejects exactly the
  keys containing a 12-bit value >= q. Encaps returns -1 and writes nothing.
* **Decaps** runs the hash check `H(dk[384k : 768k+32]) == dk[768k+32 : 768k+64]`.
  On failure it returns -1 and zeroes `K`.
* Type/length checks are enforced by the fixed-size C API; the ACVP driver
  and the fuzz harnesses handle variable-length input explicitly.

## 6. Testing strategy

| Layer | Tool | What it catches |
|---|---|---|
| Arithmetic | `tests/test_unit.c` (exhaustive where possible) | wrong constants, range bugs, rounding errors |
| End to end | `tests/test_kem.c` | round trips, determinism, implicit rejection, input checks |
| Conformance | NIST ACVP vectors (`tests/acvp`) | any deviation from FIPS 203 |
| Cross-implementation | differential test + fuzzer vs liboqs | logic errors the vectors miss |
| Memory safety | libFuzzer + ASan/UBSan/MSan, AFL++ (optional) | overflows, UB, uninitialized reads |
| Oracles in fuzzers | `abort()` on violated invariants | silent wrong results, not just crashes |
| Constant time | Valgrind, division scan, dudect | secret-dependent branches, indices, divisions, timing |

Fuzz oracles were themselves tested by mutation: removing the implicit
rejection `cmov` makes `fuzz_decaps` fail within seconds.

Why the Decaps fuzzer finds almost no new coverage: constant-time code has
(by design) almost no data-dependent branches, so coverage-guided fuzzing
mostly reaches its maximum immediately. Its value here is memory-safety
checking of arbitrary inputs under sanitizers plus the oracle checks.
