#!/usr/bin/env python3
"""Generate the NTT twiddle table used in src/ntt.c.

zetas[i] = 17^BitRev7(i) * 2^16 mod q, mapped to the centered range
(-q/2, q/2]. 17 is the primitive 256-th root of unity mod q = 3329
chosen in FIPS 203 Section 4.3; the factor 2^16 puts it in Montgomery form.
"""
Q = 3329


def bitrev7(i: int) -> int:
    return int(f"{i:07b}"[::-1], 2)


def zetas():
    out = []
    for i in range(128):
        v = pow(17, bitrev7(i), Q) * (1 << 16) % Q
        if v > Q // 2:
            v -= Q
        out.append(v)
    return out


if __name__ == "__main__":
    print(", ".join(str(z) for z in zetas()))
