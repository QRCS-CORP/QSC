# Memory, integer and processor support

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/Utilities/Results/README.md) · [Results](../../Assurance/Components/Utilities/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**QSC passed all 36 targets for the selected memory, arithmetic and processor support routines.** Reviewers also confirmed that optimized code retained explicit stores to clear memory.

These routines move and compare bytes, perform integer operations and select processor features. Cryptographic callers depend on them to respect the supplied buffer boundaries.

[Qualification decision](../../Assurance/qualification-status.json#L681) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

The review covered buffer allocation, copying and erasure, integer encoding and selection, 128-bit arithmetic, data transposition and processor feature detection.

| QSA-13A | Evaluated configuration |
|---|---|
| Revisions | Production [4889ff08](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736) · Workflow files [26d325fb](https://github.com/QRCS-CORP/QSC/commit/26d325fb419b77cab62e6d7debc021c91b01e0dd) |
| Platforms and builds | Windows Server 2022 with MSVC, Ubuntu 24.04 with GCC and Clang, and macOS 15 with Apple Clang. Linux included baseline, AVX, AVX2 and AVX-512 builds. Selected object reviews also covered ARM64. |

## 2. How the review evaluated the implementation

The timing comparison held the public buffer length at 64 bytes while varying the input class. This isolates variation at a common input size for equality, verification, conditional movement and erasure.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Native and supplemental work | All 10 initial and 26 supplemental targets passed. The [QSA-13A-MEMORY_BOUNDARY](../../Assurance/Components/Utilities/Results/Tests/QSA-13A-MEMORY_BOUNDARY.json) and [QSA-13A-INTEGER_REFERENCE](../../Assurance/Components/Utilities/Results/Tests/QSA-13A-INTEGER_REFERENCE.json) checks each passed in 10 current observations. |
| Bounded verification | CBMC verified four C contracts and BINSEC verified four selected scalar binary contracts. The control cases produced their expected results. |
| Timing | Each compiler contributed 999,780 measurements per operation. The largest absolute t statistic was at most 2.529, below the threshold of 10. |
| Compiled erasure | All five inspected Linux object archives retained explicit zero stores in the secure erasure routine. |
| Additional source coverage | The supplemental harness reached 78.72% of executable lines in donna128, 77.19% in transpose and 67.14% in cpuidex. Its coverage stands separately from the initial measurements. |

## 4. Final technical security assessment

The evidence supports the tested buffer boundaries, integer operations and selected scalar contracts. Object inspection shows that the examined compilers preserved clearing instructions, while timing observations describe the measured fixed-size workloads.

Broader acceptance requires a review of the remaining public functions, operand widths and instruction sets. The timing observations and selected binary proofs apply only to the measured operations and compiled paths.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/Utilities/README.md) · [Technical analysis](../../Assurance/Components/Utilities/Analysis/README.md) · [Coverage](../../Assurance/Components/Utilities/Results/coverage.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/Utilities/Results/README.md) · [Results](../../Assurance/Components/Utilities/Results/results.json) · [Artifact register](../../Assurance/Components/Utilities/Results/artifacts.json) |
| Which conclusions apply? | [Claims](../../Assurance/Components/Utilities/Results/claims.json) · [Method applicability](../../Assurance/Components/Utilities/Results/applicability.json) · [Dependencies](../../Assurance/Components/Utilities/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
