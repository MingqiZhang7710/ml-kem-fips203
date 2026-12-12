# Test summary (20261207-1047)

- Host: AMD Ryzen 7 8845H w/ Radeon 780M Graphics, 16 threads
- OS: Ubuntu 22.04.5 LTS, kernel 5.15.167.4-microsoft-standard-WSL2
- Compilers: gcc (Ubuntu 11.4.0-1ubuntu1~22.04.3) 11.4.0; Ubuntu clang version 14.0.0-1ubuntu1.1
- Commit: e2f5463

**21 passed, 0 failed**

| Check | Result | Detail |
|---|---|---|
| ctest (gcc, Release) | PASS | 100% tests passed, 0 tests failed out of 4 |
| ctest (clang, Release) | PASS | 100% tests passed, 0 tests failed out of 4 |
| differential vs liboqs (20000 seeds x 3) | PASS | 0 mismatches |
| sanitizer address,undefined (clang) | PASS | unit, kem, acvp, diff |
| sanitizer address,undefined (gcc) | PASS | unit, kem, acvp, diff |
| sanitizer memory (clang) | PASS | unit, kem, acvp |
| valgrind constant-time (gcc -O2) | PASS | no secret-dependent branch/index |
| no division instructions (gcc -O2) | PASS | objdump scan |
| valgrind constant-time (gcc -O3) | PASS | no secret-dependent branch/index |
| no division instructions (gcc -O3) | PASS | objdump scan |
| valgrind constant-time (gcc -Os) | PASS | no secret-dependent branch/index |
| no division instructions (gcc -Os) | PASS | objdump scan |
| valgrind constant-time (clang -O2) | PASS | no secret-dependent branch/index |
| no division instructions (clang -O2) | PASS | objdump scan |
| valgrind constant-time (clang -O3) | PASS | no secret-dependent branch/index |
| no division instructions (clang -O3) | PASS | objdump scan |
| valgrind constant-time (clang -Os) | PASS | no secret-dependent branch/index |
| no division instructions (clang -Os) | PASS | objdump scan |
| dudect Decaps valid-vs-random (300s) | PASS | max t:   +2.08 |
| dudect Decaps valid-vs-flip (120s) | PASS | max t:   +1.98 |
| dudect detects leaky control (30s) | PASS | max t:  +43.60 |

## NIST ACVP
```

function                parameter set     pass  fail
decapsulation           ML-KEM-1024         10     0
decapsulation           ML-KEM-512          10     0
decapsulation           ML-KEM-768          10     0
decapsulationKeyCheck   ML-KEM-1024         10     0
decapsulationKeyCheck   ML-KEM-512          10     0
decapsulationKeyCheck   ML-KEM-768          10     0
encapsulation           ML-KEM-1024         25     0
encapsulation           ML-KEM-512          25     0
encapsulation           ML-KEM-768          25     0
encapsulationKeyCheck   ML-KEM-1024         10     0
encapsulationKeyCheck   ML-KEM-512          10     0
encapsulationKeyCheck   ML-KEM-768          10     0
keyGen                  ML-KEM-1024         25     0
keyGen                  ML-KEM-512          25     0
keyGen                  ML-KEM-768          25     0
TOTAL                                      240     0
```

## Benchmark
### vs liboqs (default build, AVX2 where available)
Median cycles over 5000 runs

| Parameter set | KeyGen | Encaps | Decaps | liboqs KeyGen | liboqs Encaps | liboqs Decaps |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-512 | 145274 | 163096 | 204060 | 18278 | 20444 | 25042 |
| ML-KEM-768 | 236398 | 259274 | 321062 | 30324 | 31540 | 39482 |
| ML-KEM-1024 | 373654 | 396188 | 470136 | 40242 | 42826 | 53694 |

### vs liboqs (portable C build, no AVX2)
Median cycles over 5000 runs

| Parameter set | KeyGen | Encaps | Decaps | liboqs KeyGen | liboqs Encaps | liboqs Decaps |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-512 | 145008 | 161614 | 202502 | 79762 | 85500 | 104804 |
| ML-KEM-768 | 303506 | 263834 | 320454 | 129732 | 128630 | 154812 |
| ML-KEM-1024 | 373692 | 399684 | 473974 | 193458 | 189050 | 222110 |
