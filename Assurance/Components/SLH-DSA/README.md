# QSA-08B | SLH-DSA implementation qualification

Production source baseline: `0b0971465700d73aa1bc27854e97826b07871cbf`.

## Scope

Six FIPS 205 SHAKE parameter sets (128s, 128f, 192s, 192f, 256s, 256f); the QRCS SHAKE-512s extension; and four configured compatibility profiles. The extension and configured compatibility profiles are assessed separately from the FIPS 205 fixture results.

## Qualification methods

- Native matrix: GCC, Clang, MSVC and Apple Clang; scalar, AVX2, AVX-512 and ARM64 where supported; release, ASan/UBSan or MSVC ASan, coverage and compiler static analysis.
- Independent public fixtures: pinned ACVP FIPS 205 corpus, verified Git blob identifiers and SHA-256 provenance; bounded representative external-interface SHAKE records for key generation, signature generation and verification, including supported prehash modes.
- Native API lifecycle: seeded and callback key generation, attached signatures, context boundaries, negative verification, randomness failure and output sentinels.
- Extended analysis: CBMC address-field encoding and copy isolation; BINSEC relational address serialization under synthetic symbolic inputs; Dudect screening of SHAKE-128f address PRF and single-input tweakable hash; instrumented scalar and AVX2 verification mutations.
- Timing and static results are scoped to the tested operations, compiler and binary; no whole-protocol constant-time or certification claim.

## Evidence

Each runner preserves its source baseline, commands, build and execution logs, results and provenance as applicable. A qualified status requires review of the completed runs and their primary artifacts. Pending execution is not a pass.

Status: Qualification in progress.
