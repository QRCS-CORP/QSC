# QSA-01A: Keccak and SHA-3 scalar qualification

Status: registered qualification campaigns passed. [Assurance results](Evidence/README.md).

Source baseline: 9f152147ba5cec62b443753dad9df3e1886da880.
Scope: Linux x86-64 GCC 14, compact scalar production selection, direct calls to both 24-round permutation implementations. The harness links only sha3.c, intutils.c and memutils.c from the unchanged library. This is a focused component build, not the complete production library binary.

## Test register

| ID | Objective | Cases |
|---|---|---:|
| QSC-SHA3-FUNC-001 | Compact 24-round permutation | 34 |
| QSC-SHA3-FUNC-002 | Unrolled 24-round permutation | 34 |
| QSC-SHA3-FUNC-003 | SHA3-256 one-shot | 22 |
| QSC-SHA3-FUNC-004 | SHA3-512 one-shot | 22 |
| QSC-SHA3-FUNC-005 | QSC SHA3-128 extension one-shot | 22 |
| QSC-SHA3-FUNC-006 | SHA3-256 streaming | 22 |
| QSC-SHA3-FUNC-007 | SHA3-512 streaming | 22 |
| QSC-SHA3-FUNC-008 | QSC SHA3-128 extension streaming | 22 |
| QSC-SHA3-FUNC-009 | Observable context disposal | 1 |
| QSC-SHA3-FUNC-010 | SHA3-256 full-block updates | 22 |
| QSC-SHA3-FUNC-011 | SHA3-512 full-block updates | 22 |
| QSC-SHA3-FUNC-012 | QSC SHA3-128 full-block updates | 22 |

Public vectors are generated using an independent lane-indexed Python Keccak-f[1600] implementation, with SHA3-256 and SHA3-512 cross-checked using hashlib. The QSC 128-bit digest uses rate 168, domain 0x06 and 16-byte output; it is not a FIPS 202 SHA-3 digest profile. Fixed seed and explicit lengths are recorded in the generator. Permutation records are little-endian uint64 lanes. The tests exercise rate boundaries and the 256-byte one-shot threshold.

## Reproduction

Use the dedicated GitHub Actions workflow. The underlying command at repository root is:

    python3 Assurance/Common/Runners/gcc_functional.py Assurance/Components/SHA3/profile.json "$RUNNER_TEMP/qsa01a"

The campaign uses release-like -O2 and a separate ASan/UBSan build with leak detection. Acceptance requires all twelve distinct IDs exactly once per build, successful process exit and no reported sanitizer errors. A failed build or incomplete test inventory cannot pass. Raw vectors, logs, binaries, results.json, human summary and SHA256SUMS are uploaded even on failure.

## Supporting verification

[Static analysis and coverage](ANALYSIS.md), [timing and binary analysis](TIMING.md), [formal verification](FORMAL.md), and [compiled-code findings](Evidence/BINARY.md) document the complementary methods. The selected toolchain versions and current qualification scope are recorded in the evidence manifest. Production source remains protected.

References: [FIPS 202](https://doi.org/10.6028/NIST.FIPS.202), section 3 (permutation), section 4 (sponge), section 6 (functions). Existing QRCS test evidence is separate from these new independent-vector tests.
