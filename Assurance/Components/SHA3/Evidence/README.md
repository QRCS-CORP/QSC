# QSC Keccak and SHA-3 implementation assurance

**QSA-01A | GCC 14.2.0 | Linux x86-64 scalar | Source revision `9f152147ba5cec62b443753dad9df3e1886da880`**

QRCS completed the scalar Keccak and SHA-3 qualification campaign with independent reference agreement, instrumented execution, static analysis, formal C-model verification, relational binary verification and statistical timing evaluation. All registered executable qualification campaigns passed. The evidence applies to the specified source revision and the isolated component build of SHA-3, integer and memory utilities.

## Qualification results

| Verification discipline | Result |
|---|---|
| Functional and sanitizer execution | 12 groups and 267 cases per build; 534 case executions across the two builds |
| GCC static analysis | Zero diagnostics; controls qualified |
| Selected functions | 14 / 14 |
| Selected source lines | 2,477 / 2,480 (99.88%) |
| Permutation source lines | 2,346 / 2,346 (100%) |
| Raw branch coverage | 76 / 130 (58.46%) |
| CBMC | Four verification contracts; both controls qualified |
| BINSEC | Compact and unrolled permutation relational checks verified; both controls qualified |
| Timing screening | Four targets completed; both controls qualified |
| Evidence integrity | Primary records and file hashes reconciled |

The three unexecuted source lines are specific to the alternate Keccak suffix with its high bit set. SHA-3 uses domain 0x06. Raw branch counts and their source-anchored dispositions are retained in the coverage register.

## Formal verification

CBMC 6.8.0 verified initialization and disposal of the documented state fields, and the enabled memory and arithmetic properties of both 24-round permutation entry points, over arbitrary input state and valid allocated buffers. The unwind bound is 202 with unwinding assertions enabled.

BINSEC 0.11.3 verified secret-independent control flow and memory addressing for both 24-round permutation entries in the dedicated GCC scalar analysis executable. The model classifies the 1,600-bit state as secret, with public round count, fixed object addresses and concrete stack pointer. The positive and negative controls qualified.

## Timing evaluation

Dudect fixed-versus-pseudorandom screening on GitHub-hosted x86-64 accumulated 999,780 accepted uncropped observations per target. The detection threshold was 10.

| Target | Maximum absolute t | Outcome |
|---|---:|---|
| Compact permutation | 1.296 | No timing difference detected |
| Unrolled permutation | 1.889 | No timing difference detected |
| SHA3-256, 32 bytes | 2.363 | No timing difference detected |
| SHA3-256, 257 bytes | 3.372 | No timing difference detected |

## Evidence and reproduction

- [Machine-readable claims](claims.json)
- [Evidence manifest](manifest.json)
- [Coverage disposition](coverage-disposition.json)
- [Compiled-code review](BINARY.md)
- [Test methodology and reproduction](../README.md)
- [Toolchain register](../../../Common/Toolchain/gcc14-linux-x64.json)

The manifest links each successful primary evidence artifact to its execution and SHA-256 identity. The archive is prepared for QRCS publication approval. Expanded architecture and compiler profiles follow the same verification methodology.
