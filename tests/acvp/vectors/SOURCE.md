# NIST ACVP test vectors for ML-KEM

Copied unmodified from the NIST ACVP-Server repository:

- Repository: https://github.com/usnistgov/ACVP-Server
- Commit: `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01)
- `gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json`
  -> `keyGen-internalProjection.json`
- `gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json`
  -> `encapDecap-internalProjection.json`

`internalProjection.json` contains both the inputs and the expected outputs of every
test case. Coverage:

| Test group | Per parameter set | What it checks |
|---|---|---|
| keyGen (AFT) | 25 | `ML-KEM.KeyGen_internal(d, z)` -> (ek, dk) |
| encapsulation (AFT) | 25 | `ML-KEM.Encaps_internal(ek, m)` -> (c, K) |
| decapsulation (VAL) | 10 | valid ciphertexts and modified ciphertexts (implicit rejection key) |
| encapsulationKeyCheck (VAL) | 10 | FIPS 203 Section 7.2 modulus check |
| decapsulationKeyCheck (VAL) | 10 | FIPS 203 Section 7.3 hash check |

Total: 80 cases x 3 parameter sets = 240.

These files are a work of the U.S. Government (NIST) and are not subject to copyright
protection in the United States.
