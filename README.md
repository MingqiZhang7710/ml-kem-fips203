# ML-KEM (FIPS 203) in C

[![CI](https://github.com/MingqiZhang7710/ml-kem-fips203/actions/workflows/ci.yml/badge.svg)](https://github.com/MingqiZhang7710/ml-kem-fips203/actions/workflows/ci.yml)

A from-the-specification implementation of **ML-KEM-512 / 768 / 1024**
(NIST FIPS 203, the standardized form of CRYSTALS-Kyber) in portable C11,
together with the tooling that shows it is correct, memory-safe and
constant-time: NIST ACVP vectors, differential testing against liboqs,
libFuzzer/AFL++ with sanitizers, Valgrind-based constant-time checking,
a machine-code scan for division instructions (KyberSlash) and dudect.

> **Educational / research code. Not audited. Do not use in production.**
> Use a maintained library such as liboqs, mlkem-native, AWS-LC, BoringSSL or wolfSSL instead.

## Highlights

- **Spec-faithful:** every function cites its FIPS 203 algorithm and step numbers
  ([algorithm map](docs/DESIGN.md#2-fips-203-algorithm-map)).
- **Conformance:** passes all **240** NIST ACVP test cases (KeyGen, Encaps, Decaps,
  and both key checks) for all three parameter sets.
- **Byte-for-byte identical to liboqs** on KeyGen, Encaps, Decaps and
  implicit rejection (differential test and differential fuzzer).
- **FIPS 203 input validation:** encapsulation-key modulus check (7.2) and
  decapsulation-key hash check (7.3).
- **Constant time by construction:** no secret-dependent branches, memory
  indices or divisions; constant-time FO comparison and implicit-rejection select;
  value barriers against compiler "optimizations" (Clangover).
- **15 fuzz harnesses** (5 targets x 3 parameter sets) with oracles, not just crash detection.
- **CI:** gcc/clang x Release/Debug, ASan+UBSan, MSan, differential tests,
  fuzzing, Valgrind at -O2/-O3/-Os, division scan, dudect.

## Architecture

```mermaid
flowchart TD
    API["include/mlkem.h<br/>mlkem{512,768,1024}_keypair / encaps / decaps<br/>_derand variants, check_ek / check_dk"]
    KEM["src/kem.c<br/>ML-KEM Alg. 16-21<br/>input checks (Sec. 7)<br/>FO transform + implicit rejection"]
    PKE["src/kpke.c<br/>K-PKE Alg. 13-15"]
    PV["src/polyvec.c<br/>vectors of k polynomials"]
    POLY["src/poly.c<br/>ByteEncode/Decode, Compress,<br/>SampleNTT, SamplePolyCBD"]
    NTT["src/ntt.c + reduce.h<br/>NTT / NTT^-1, BaseCaseMultiply,<br/>Montgomery & Barrett"]
    SYM["src/symmetric.c<br/>H, J, G, PRF, XOF"]
    SHA3["third_party/tiny_sha3<br/>SHA3 / SHAKE (FIPS 202)"]
    CT["src/ct.c<br/>ct_memcmp, ct_cmov, zeroize"]
    RNG["src/randombytes.c<br/>OS CSPRNG"]

    API --> KEM
    KEM --> PKE --> PV --> POLY --> NTT
    KEM --> SYM --> SHA3
    POLY --> SYM
    KEM --> CT
    KEM --> RNG
```

```mermaid
flowchart LR
    subgraph Verification
      ACVP[NIST ACVP vectors] --> IMPL
      DIFF[liboqs differential] --> IMPL
      FUZZ["libFuzzer / AFL++<br/>ASan UBSan MSan + oracles"] --> IMPL
      VG["Valgrind<br/>secrets = undefined"] --> IMPL
      DIV["objdump scan<br/>no div on secret paths"] --> IMPL
      DUDECT["dudect<br/>Welch t-test"] --> IMPL
    end
    IMPL((libmlkem))
```

## Repository layout

```
include/            public header
src/                implementation (see docs/DESIGN.md)
tests/              unit, KEM, ACVP driver + vectors, liboqs differential test
fuzz/               libFuzzer harnesses (also build with AFL++)
ct/                 Valgrind constant-time check, dudect harness
bench/              cycle-count benchmark (optionally vs liboqs)
scripts/            setup, full test run, 24 h fuzzing, liboqs build, helpers
results/            summaries written by the scripts
third_party/        tiny_sha3, dudect (vendored, MIT)
docs/DESIGN.md      design decisions and FIPS 203 algorithm map
```

## Build and test

Requirements: CMake >= 3.16, a C11 compiler (gcc or clang), Python 3.
Fuzzing needs clang; the constant-time check needs Valgrind.

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure   # unit + KEM + 240 NIST ACVP cases
./build/bench
```

On Ubuntu 22.04/24.04 (including WSL2) one script installs everything
(compilers, sanitizers, libFuzzer, AFL++, Valgrind) and builds liboqs:

```bash
bash scripts/setup_wsl.sh          # once
bash scripts/run_all_tests.sh      # every check, ~10 min; writes results/test-*/summary.md
```

### Individual checks

```bash
# Differential test against liboqs
bash scripts/build_liboqs.sh ~/.cache/ml-kem-fips203/oqs
cmake -S . -B build -DMLKEM_LIBOQS_DIR=$HOME/.cache/ml-kem-fips203/oqs && cmake --build build
./build/test_diff_liboqs 20000

# Sanitizers
cmake -S . -B build-asan -DCMAKE_C_COMPILER=clang -DMLKEM_SANITIZERS=address,undefined
cmake --build build-asan && ctest --test-dir build-asan

# Fuzzing (libFuzzer)
cmake -S . -B build-fuzz -DCMAKE_C_COMPILER=clang -DMLKEM_BUILD_FUZZ=ON \
      -DMLKEM_SANITIZERS=address,undefined -DMLKEM_LIBOQS_DIR=$HOME/.cache/ml-kem-fips203/oqs
cmake --build build-fuzz
./build-fuzz/fuzz_decaps_768 -max_total_time=600

# Long campaign over all 15 harnesses (runs in ~/mlkem-fuzz, results in results/fuzz-*)
tmux new -s fuzz 'bash scripts/run_fuzz_24h.sh 24'

# Constant time
cmake -S . -B build-ct -DMLKEM_BUILD_CT=ON && cmake --build build-ct
valgrind --error-exitcode=1 --track-origins=yes ./build-ct/ct_valgrind
bash scripts/check_no_div.sh build-ct/libmlkem.a
./build-ct/dudect_decaps 600 valid-vs-random
```

### CMake options

| Option | Default | Meaning |
|---|---|---|
| `MLKEM_BUILD_TESTS` | ON | unit, KEM and ACVP tests |
| `MLKEM_BUILD_BENCH` | ON | benchmark |
| `MLKEM_BUILD_FUZZ` | OFF | libFuzzer harnesses (clang / afl-clang-fast) |
| `MLKEM_BUILD_CT` | OFF | Valgrind and dudect targets |
| `MLKEM_SANITIZERS` | "" | e.g. `address,undefined` or `memory` |
| `MLKEM_LIBOQS_DIR` | "" | liboqs prefix: enables differential tests and comparison benchmark |

## API

```c
#include "mlkem.h"

uint8_t ek[MLKEM768_EK_BYTES], dk[MLKEM768_DK_BYTES];
uint8_t c[MLKEM768_CT_BYTES], k_alice[32], k_bob[32];

mlkem768_keypair(ek, dk);           /* Alice */
mlkem768_encaps(c, k_bob, ek);      /* Bob: returns -1 if ek fails the modulus check */
mlkem768_decaps(k_alice, c, dk);    /* Alice: returns -1 if dk fails the hash check */
/* k_alice == k_bob */
```

`*_derand` variants take the randomness (`d`, `z`, `m`) as arguments for
known-answer tests, differential testing and fuzzing.

## Results

Reference run of `scripts/run_all_tests.sh` (21/21 checks passed) on a cloud VM:
Intel Xeon @ 2.1 GHz, 2 vCPU, Ubuntu 24.04, gcc 13.3, clang 18.1.
Re-run the script to regenerate everything on your own machine; raw output goes to `results/`.

| Check | Result |
|---|---|
| NIST ACVP (keyGen, encapsulation, decapsulation, ek check, dk check) | **240 / 240** passed (80 per parameter set) |
| Differential vs liboqs 0.16.0 (KeyGen, Encaps, Decaps, implicit rejection, invalid-ek handling) | 3 x 20,000 seeds, **0 mismatches** |
| Unit / KEM / ACVP under ASan+UBSan (gcc, clang) and MSan (clang) | clean |
| Valgrind constant-time check, gcc and clang at -O2 / -O3 / -Os | **no secret-dependent branches or memory indices** |
| Division-instruction scan, same 6 builds | none on secret paths |
| dudect, Decaps, honest vs random ciphertexts (300 s) | max \|t\| = 1.48 (threshold 10) |
| dudect, Decaps, honest vs 1-bit-flipped ciphertexts (120 s) | max \|t\| = 2.23 |
| dudect negative control (early-exit compare) | leak detected, \|t\| = 36.96 (harness works) |
| Fuzzing, 15 harnesses, ASan+UBSan | CI: 30 s per harness per push. Long campaign: results in `results/fuzz-*/summary.md` |

Every check was also validated against a deliberately broken build:
removing the implicit-rejection `cmov` is caught by `fuzz_decaps` within seconds,
an `if (fail)` in Decaps is reported by Valgrind, and re-introducing `/ q` in
`Compress` is flagged by the division scan at `-Os`.

**Performance** (median cycles, 5,000 runs, same VM; numbers vary across machines):

| | KeyGen | Encaps | Decaps |
|---|---:|---:|---:|
| ML-KEM-512, this implementation | 80,234 | 83,626 | 103,290 |
| ML-KEM-512, liboqs portable C | 41,516 | 45,604 | 55,798 |
| ML-KEM-768, this implementation | 122,420 | 120,150 | 150,620 |
| ML-KEM-768, liboqs portable C | 64,874 | 70,958 | 84,138 |
| ML-KEM-768, liboqs AVX2 | 19,230 | 21,742 | 23,090 |
| ML-KEM-1024, this implementation | 212,736 | 209,392 | 235,874 |
| ML-KEM-1024, liboqs portable C | 105,200 | 114,768 | 122,654 |

This implementation is roughly 2x slower than liboqs's portable C code and about 6x slower
than its AVX2 code (ML-KEM-768). Profiling shows about half the time is spent in Keccak:
tiny_sha3 favors size and readability over speed. The code is written for
clarity and auditability first.

## Design notes

See [docs/DESIGN.md](docs/DESIGN.md). In short:

- **Avoiding KyberSlash:** `Compress_d` is a multiply-and-shift
  (`(x*2^d + q/2) * 20642679 >> 36`), exact for every input (exhaustively tested).
  `scripts/check_no_div.sh` inspects the compiled code at every optimization level;
  re-introducing `x / q` is caught at `-Os`.
- **Implicit rejection:** the re-encryption comparison ORs all byte differences
  together and selects between `K'` and `J(z‖c)` with a mask; no `memcmp`, no `if`.
- **Compiler-proofing:** value barriers keep clang from turning masks back into branches.
- **Injectable randomness:** `*_derand` functions make every operation deterministic for testing.
- **Zeroization** of seeds, noise, intermediate messages and hash states.

## Third-party code and data

- [tiny_sha3](https://github.com/mjosaarinen/tiny_sha3) (MIT): SHA-3 / SHAKE
- [dudect](https://github.com/oreparaz/dudect) (MIT): timing-leakage test
- [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server): test vectors
- [liboqs](https://github.com/open-quantum-safe/liboqs) (MIT): reference for differential testing (downloaded, not vendored)

Details and pinned commits: [third_party/README.md](third_party/README.md),
[tests/acvp/vectors/SOURCE.md](tests/acvp/vectors/SOURCE.md).

## References

- NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, August 2024.
- D. J. Bernstein et al., *KyberSlash: Exploiting secret-dependent division timings in Kyber implementations*, 2024.
- O. Reparaz, J. Balasch, I. Verbauwhede, *Dude, is my code constant time?*, DATE 2017.
- A. Langley, *ctgrind*: checking that functions are constant time with Valgrind, 2010.

## License

MIT, see [LICENSE](LICENSE). Third-party components keep their own licenses.
