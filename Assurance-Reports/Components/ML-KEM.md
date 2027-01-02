# ML-KEM key encapsulation and the Kyber-1280 extension

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/ML-KEM/Results/README.md) · [Results](../../Assurance/Components/ML-KEM/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**The three standard ML-KEM parameter sets and the QSC Kyber-1280 extension passed the recorded functional checks.** An independent implementation also reproduced the 16 extension cases on three execution paths.

Key encapsulation lets one party send a ciphertext from which the intended recipient recovers a shared secret. The checks compared the results of the two roles for the selected parameter sets.

[Qualification decision](../../Assurance/qualification-status.json#L816) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

The campaign exercised key generation, encapsulation and decapsulation through parameter-specific and build-selected interfaces. ML-KEM-512, ML-KEM-768 and ML-KEM-1024 are the standard profiles. Kyber-1280 is a separate QSC extension.

| QSA-07A | Evaluated configuration |
|---|---|
| Revisions | Production [c7a37bcf](https://github.com/QRCS-CORP/QSC/commit/c7a37bcfe3c845ebdf039fd6ba23dde72f5b5aa7) |
| Platforms and builds | The 20 native profiles included GCC, Clang, MSVC and Apple Clang builds with scalar, AVX2, AVX-512 and ARM64 configurations. The independent extension comparison covered scalar, AVX2 and ARM64. |

The [primary records](../../Assurance/Components/ML-KEM/Results/results.json) identify the qualification revision and the exact profile for each execution.

## 2. How the review evaluated the implementation

The team checked an independent, configurable reference implementation against 180 standard public cases before using it to compare Kyber-1280 results. This separates evidence for the extension from correspondence with the standard profiles. Additional checks examined how the scalar implementation converts messages to and from polynomial form.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Functional coverage | All 32 jobs succeeded. The native profiles completed 18,560 case executions across 740 functional groups. |
| Extension comparison | [QSA-MLKEM-1280-REF-001](../../Assurance/Components/ML-KEM/Results/Tests/QSA-MLKEM-1280-REF-001.json) matched all 16 reference cases on each of three paths, for 48 comparisons. |
| Instrumented execution | The campaign completed 296 sanitizer groups and 100,000 fuzzing calls. The scalar GCC build exercised 449 of 460 executable lines in kyberbase.c. |
| Bounded verification | [QSA-MLKEM-CBMC-001](../../Assurance/Components/ML-KEM/Results/Tests/QSA-MLKEM-CBMC-001.json) and [QSA-MLKEM-CBMC-002](../../Assurance/Components/ML-KEM/Results/Tests/QSA-MLKEM-CBMC-002.json) each verified all 6,253 checks. BINSEC verified both selected compiled targets under the recorded models. |
| Timing | Six observations covering 6,298,614 samples detected no timing difference in the selected scalar encoding, packing and decoding operations. |

## 4. Final technical security assessment

The results support the tested key encapsulation interfaces and give a separate basis for confidence in the extension. The selected conversion checks and timing observations apply to the modelled operations and measured builds.

Broader acceptance requires review of the release binaries across function calls and runtime dispatch, additional API and key lifetime checks, wider leakage analysis and confirmation that upstream dependencies match the evaluated configurations.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/ML-KEM/README.md) · [Technical analysis](../../Assurance/Components/ML-KEM/Analysis/README.md) · [Coverage](../../Assurance/Components/ML-KEM/Results/coverage.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/ML-KEM/Results/README.md) · [Results](../../Assurance/Components/ML-KEM/Results/results.json) · [Artifact register](../../Assurance/Components/ML-KEM/Results/artifacts.json) |
| Recorded runs | [49878394454](https://github.com/QRCS-CORP/QSC/actions/runs/49878394454) · [49875717339](https://github.com/QRCS-CORP/QSC/actions/runs/49875717339) · [49878405660](https://github.com/QRCS-CORP/QSC/actions/runs/49878405660) · [49893759286](https://github.com/QRCS-CORP/QSC/actions/runs/49893759286) |
| Which conclusions apply? | [Claims](../../Assurance/Components/ML-KEM/Results/claims.json) · [Method applicability](../../Assurance/Components/ML-KEM/Results/applicability.json) · [Dependencies](../../Assurance/Components/ML-KEM/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
