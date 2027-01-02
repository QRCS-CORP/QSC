# HQC key encapsulation

[QSC assurance](../README.md) · [Qualification record](../../Assurance/Common/Reports/HQCNativeQualification/results.json) · [Native run](https://github.com/QRCS-CORP/QSC/actions/runs/49961472169) · [Indexed tests](https://github.com/QRCS-CORP/QSC/blob/cc9098c405bce8a699d3e0ad8a911882e0971c5f/Assurance/Components/HQC/Results/README.md)

**QSC passed all 18 native HQC qualification jobs.** The 54 builds produced 432 passing observations across eight named groups. The campaign exercised agreement on shared secrets, repeatable outputs for known inputs and the specified response to altered inputs.

HQC establishes a shared secret between the holder of a public key and the recipient of a ciphertext. Each test group recorded a separate observation for each build.

[Qualification decision](../../Assurance/qualification-status.json#L899) · Native functional checks complete, extended acceptance pending.

## 1. Qualification scope

QSA-17B evaluated the QSC implementation of Hamming Quasi-Cyclic key encapsulation at [source revision edaab8b](https://github.com/QRCS-CORP/QSC/commit/edaab8bed402a08d1c2716492545553abf59afb0). The [original results](https://github.com/QRCS-CORP/QSC/blob/cc9098c405bce8a699d3e0ad8a911882e0971c5f/Assurance/Components/HQC/Results/results.json) identify the assurance revision, build profiles and archive for each job. The review at [230eabe](https://github.com/QRCS-CORP/QSC/commit/230eabedeb5db7bfb3641cdb2b9659eeffeb23f2) matched the contents of all six registered HQC implementation files to the measured source. The original dependency and build choices remain part of the result.

## 2. Builds and methods

The release builds exercise the configured implementation. The sanitizer builds add runtime checks for implementation errors along the paths executed.

| Compiler | Release profiles | Sanitizer profiles |
|---|---|---|
| GCC | Scalar, AVX2, AVX-512 and ARM64 | Scalar, AVX2 and ARM64 |
| Clang | Scalar, AVX2 and AVX-512 | Scalar and AVX2 |
| Apple Clang | ARM64 | ARM64 |
| MSVC | Scalar and AVX2 | Scalar and AVX2 |
| **Total** | **10** | **8** |

## 3. What passed

Each of the eight groups supplied 54 passing observations. The [test index](https://github.com/QRCS-CORP/QSC/blob/cc9098c405bce8a699d3e0ad8a911882e0971c5f/Assurance/Components/HQC/Results/README.md) links the group identifiers to their individual records.

| Test purpose | Groups | Passing observations |
|---|---:|---:|
| Reproduce a seeded QSC known-answer result | 1 | 54 |
| Generate keys, encapsulate and decapsulate through the generic interface | 1 | 54 |
| Exercise the HQC-1, HQC-3 and HQC-5 interfaces with seeded and negative checks | 3 | 162 |
| Check private-key integrity, public-key integrity and ciphertext integrity, including implicit rejection and shared-secret disagreement | 3 | 162 |
| **Total** | **8** | **432** |

The campaign also counts **5,400 generic round trips**. A round trip is one complete key-establishment exercise inside a group. The sanitizer profiles account for 192 of the group executions and 2,400 of the round trips. Both figures are included in the respective totals.

## 4. Final technical security assessment

The measured builds support the recorded functional and sanitizer qualification of the QSC HQC interfaces. The negative checks establish the observed behaviour for the tested changes to keys and ciphertexts. The seeded regression uses QSC's own reference values.

The [qualification decision](../../Assurance/qualification-status.json) reserves broader acceptance for independent upstream conformance, wider API coverage, static analysis, coverage measurement, fuzzing, timing, formal properties and dependency review. A deployment relying on one of these properties needs the corresponding evidence.

## 5. Evidence trace

QRCS matched all eight test identities and source revisions. Each of the 432 indexed observations points to its execution and retained archive member. All 18 archives matched their SHA-256 digests, sizes and CRC checks. The review also matched all 462 registered member hashes, 444 entries in the embedded manifests and 55 component manifest entries.

[Archive register](https://github.com/QRCS-CORP/QSC/blob/cc9098c405bce8a699d3e0ad8a911882e0971c5f/Assurance/Components/HQC/Results/artifacts.json) · [Claims](https://github.com/QRCS-CORP/QSC/blob/cc9098c405bce8a699d3e0ad8a911882e0971c5f/Assurance/Components/HQC/Results/claims.json) · [Applicability](https://github.com/QRCS-CORP/QSC/blob/cc9098c405bce8a699d3e0ad8a911882e0971c5f/Assurance/Components/HQC/Results/applicability.json) · [Dependencies](https://github.com/QRCS-CORP/QSC/blob/cc9098c405bce8a699d3e0ad8a911882e0971c5f/Assurance/Components/HQC/Results/dependency-map.json) · [Original review](../../Assurance/Common/Reports/HQCNativeQualification/README.md) · [Checksums](../../Assurance/Common/Reports/HQCNativeQualification/SHA256SUMS)
