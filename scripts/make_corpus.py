#!/usr/bin/env python3
"""Build seed corpora for the fuzz harnesses from the NIST ACVP vectors.

Usage: make_corpus.py <vectors dir> <output dir>
Creates <output dir>/<harness>_<P>/seed_XXX files matching each harness's
input layout (see the comment at the top of each fuzz/fuzz_*.c).
"""
import json
import os
import sys


def write(outdir, name, idx, blob):
    d = os.path.join(outdir, name)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, f"seed_{idx:03d}"), "wb") as f:
        f.write(blob)


def main():
    vec, out = sys.argv[1], sys.argv[2]
    kg = json.load(open(os.path.join(vec, "keyGen-internalProjection.json")))
    ed = json.load(open(os.path.join(vec, "encapDecap-internalProjection.json")))
    n = 0
    for g in kg["testGroups"]:
        p = g["parameterSet"].split("-")[-1]
        for i, t in enumerate(g["tests"][:8]):
            d, z = bytes.fromhex(t["d"]), bytes.fromhex(t["z"])
            write(out, f"roundtrip_{p}", i, d + z + bytes(32) + bytes([i, 0, 1]))
            write(out, f"diff_{p}", i, bytes([0]) + d + z + bytes(32))
            n += 2
    for g in ed["testGroups"]:
        p = g["parameterSet"].split("-")[-1]
        for i, t in enumerate(g["tests"][:8]):
            if "c" in t:
                write(out, f"decaps_{p}", i + 100 * (g["tgId"]), bytes.fromhex(t["c"]))
                n += 1
            if "ek" in t:
                m = bytes.fromhex(t.get("m", "00" * 32))
                write(out, f"ek_{p}", i + 100 * g["tgId"], bytes.fromhex(t["ek"]) + m)
                write(out, f"diff_{p}", i + 100 * g["tgId"], bytes([1]) + bytes.fromhex(t["ek"]) + m)
                n += 2
            if "dk" in t:
                c = bytes.fromhex(t.get("c", ""))
                write(out, f"dk_{p}", i + 100 * g["tgId"], bytes([0]) + bytes.fromhex(t["dk"]) + c)
                n += 1
    print(f"wrote {n} seed files to {out}")


if __name__ == "__main__":
    main()
