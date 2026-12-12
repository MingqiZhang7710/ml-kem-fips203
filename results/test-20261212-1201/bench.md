### vs liboqs (default build, AVX2 where available)
Median cycles over 5000 runs

| Parameter set | KeyGen | Encaps | Decaps | liboqs KeyGen | liboqs Encaps | liboqs Decaps |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-512 | 161120 | 178638 | 250116 | 19722 | 22990 | 25498 |
| ML-KEM-768 | 300694 | 318060 | 399152 | 35340 | 32262 | 40280 |
| ML-KEM-1024 | 482638 | 504830 | 586378 | 41496 | 51490 | 54796 |

### vs liboqs (portable C build, no AVX2)
Median cycles over 5000 runs

| Parameter set | KeyGen | Encaps | Decaps | liboqs KeyGen | liboqs Encaps | liboqs Decaps |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-512 | 162944 | 178752 | 271776 | 93746 | 107540 | 108072 |
| ML-KEM-768 | 256842 | 340404 | 418456 | 135584 | 163894 | 189088 |
| ML-KEM-1024 | 487920 | 518662 | 627000 | 210596 | 237082 | 271700 |
