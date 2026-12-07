#!/usr/bin/env python3
"""Run the NIST ACVP ML-KEM test vectors against this implementation.

Vectors: usnistgov/ACVP-Server, gen-val/json-files/ML-KEM-keyGen-FIPS203 and
ML-KEM-encapDecap-FIPS203 (internalProjection.json, which holds inputs and
expected outputs together). See tests/acvp/vectors/SOURCE.md.

Usage:
    run_acvp.py --cli build/acvp_cli --vectors tests/acvp/vectors [--verbose]

Exit status is 0 only if every test case passes.
"""
import argparse
import collections
import json
import os
import subprocess
import sys


class Driver:
    def __init__(self, cli):
        self.p = subprocess.Popen([cli], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  text=True, bufsize=1)

    def call(self, *args):
        self.p.stdin.write(" ".join(args) + "\n")
        self.p.stdin.flush()
        return self.p.stdout.readline().split()

    def close(self):
        self.p.stdin.close()
        self.p.wait()


def pset(name):
    return name.split("-")[-1]  # "ML-KEM-768" -> "768"


def run_keygen(drv, path, results, verbose):
    data = json.load(open(path))
    for g in data["testGroups"]:
        p = pset(g["parameterSet"])
        for t in g["tests"]:
            ek, dk = drv.call("keygen", p, t["d"], t["z"])
            ok = ek == t["ek"].upper() and dk == t["dk"].upper()
            results[("keyGen", g["parameterSet"])][ok] += 1
            if not ok or verbose:
                print(f"{'PASS' if ok else 'FAIL'} keyGen {g['parameterSet']} tcId={t['tcId']}")


def run_encap_decap(drv, path, results, verbose):
    data = json.load(open(path))
    for g in data["testGroups"]:
        p = pset(g["parameterSet"])
        fn = g["function"]
        for t in g["tests"]:
            if fn == "encapsulation":
                rc, c, k = drv.call("encaps", p, t["ek"], t["m"])
                ok = rc == "0" and c == t["c"].upper() and k == t["k"].upper()
            elif fn == "decapsulation":
                # Both valid and "modified ciphertext" cases carry the expected
                # key: for modified ciphertexts it is the implicit-rejection
                # key J(z || c).
                rc, k = drv.call("decaps", p, t["dk"], t["c"])
                ok = rc == "0" and k == t["k"].upper()
            elif fn == "encapsulationKeyCheck":
                (rc,) = drv.call("checkek", p, t["ek"])
                ok = (rc == "0") == t["testPassed"]
            elif fn == "decapsulationKeyCheck":
                (rc,) = drv.call("checkdk", p, t["dk"])
                ok = (rc == "0") == t["testPassed"]
            else:
                print(f"unknown function {fn}")
                ok = False
            results[(fn, g["parameterSet"])][ok] += 1
            if not ok or verbose:
                reason = t.get("reason", "")
                print(f"{'PASS' if ok else 'FAIL'} {fn} {g['parameterSet']} tcId={t['tcId']} {reason}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True)
    ap.add_argument("--vectors", required=True)
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    results = collections.defaultdict(lambda: {True: 0, False: 0})
    drv = Driver(args.cli)
    run_keygen(drv, os.path.join(args.vectors, "keyGen-internalProjection.json"), results,
               args.verbose)
    run_encap_decap(drv, os.path.join(args.vectors, "encapDecap-internalProjection.json"),
                    results, args.verbose)
    drv.close()

    total_pass = total_fail = 0
    print(f"\n{'function':<24}{'parameter set':<16}{'pass':>6}{'fail':>6}")
    for (fn, ps), r in sorted(results.items()):
        print(f"{fn:<24}{ps:<16}{r[True]:>6}{r[False]:>6}")
        total_pass += r[True]
        total_fail += r[False]
    print(f"{'TOTAL':<40}{total_pass:>6}{total_fail:>6}")
    sys.exit(0 if total_fail == 0 and total_pass > 0 else 1)


if __name__ == "__main__":
    main()
