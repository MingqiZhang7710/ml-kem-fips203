# Third-party code

| Directory | Upstream | Commit | License | Used for |
|---|---|---|---|---|
| `tiny_sha3/` | https://github.com/mjosaarinen/tiny_sha3 | `dcbb3192047c2a721f5f851db591871d428036a9` | MIT (see `tiny_sha3/LICENSE`) | SHA3-256, SHA3-512, SHAKE128, SHAKE256 (FIPS 202) |
| `dudect/` | https://github.com/oreparaz/dudect | `dc269651fb2567e46755cfb2a13d3875592968b5` | MIT (see `dudect/LICENSE`) | Statistical timing-leak test (`ct/dudect_decaps.c`) |

Both are vendored unmodified (`sha3.c`, `sha3.h`, `dudect.h` copied as-is).

Note on `tiny_sha3`: with `gcc -Os`, `sha3_keccakf` contains `idiv` instructions
for the loop-index expressions `(i + 1) % 5` / `(i + 4) % 5`. Their operands are
loop counters, not secret data, so they are allowlisted in
`scripts/check_no_div.sh` (see the comment there).

liboqs (https://github.com/open-quantum-safe/liboqs, MIT) is *not* vendored. It is
downloaded and built by `scripts/build_liboqs.sh` (pinned to 0.16.0) and is only used
as the reference implementation in the differential tests and the benchmark.
