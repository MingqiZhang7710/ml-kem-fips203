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
