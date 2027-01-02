# KMAC authentication and KMACXOF output

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/KMAC/Results/README.md) · [Scalar results](../../Assurance/Components/KMAC/Results/results.json) · [Hosted results](../../Assurance/Components/KMAC/Results/supplemental-qualification.json) · [Assessment](#4-final-technical-security-assessment)

**KMAC128 and KMAC256 reproduced the NIST known answers.** The implementation also matched the reference outputs for the tested combinations of keys, customization strings, message fragments and requested output lengths.

KMAC lets two parties with the same key check a message using an authentication tag. The agreed output mode and length are part of that calculation.

[Qualification decision](../../Assurance/qualification-status.json#L239) · Accepted for the recorded construction and platform scope.

## 1. Qualification scope

SP 800-185 profiles include KMAC128, KMAC256, KMACXOF128 and KMACXOF256. QSC adds KMAC512 and KMACXOF512. Equal-length four-lane and eight-lane processing applies to fixed-output KMAC.

| QSA-01 | Evaluated configuration |
|---|---|
| Revisions | Scalar analysis [9f152147](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880) · Hosted core [867b83da](https://github.com/QRCS-CORP/QSC/commit/867b83da22e208113b409a0ec67adbc2f5f97fdf) · Hosted platforms [e75a1af6](https://github.com/QRCS-CORP/QSC/commit/e75a1af6fd2ec58b138da176a0e74cfd1d051b4e) |
| Platforms and builds | The 18 hosted profiles included Linux GCC and Clang on x86-64 and ARM64, and Windows MSVC on x86-64. The earlier timing and formal checks used the Linux GCC scalar build. |

[Keccak family results](Keccak.md) show how the four constructions share the hosted builds. The [Lean 4 specification](../Lean4/Primitives.md) explains the corresponding mathematical operations.

## 2. How the review evaluated the implementation

The campaign compared fixed-length tags and extendable output against separate references. It repeated message processing with incremental updates to check whether fragment boundaries affected the result and compared each supported parallel lane with its corresponding single call.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Hosted execution | All 820 group executions passed across 18 profiles, including 360 supplemental executions. Sanitizers reported no diagnostics. |
| Known answers | The scalar campaign recorded two passes each for [QSC-KMAC-FUNC-001](../../Assurance/Components/KMAC/Results/Tests/QSC-KMAC-FUNC-001.json) and [QSC-KMAC-FUNC-002](../../Assurance/Components/KMAC/Results/Tests/QSC-KMAC-FUNC-002.json), the KMAC128 and KMAC256 NIST cases. |
| Fragmentation and output | [QSC-KMAC-FUNC-011](../../Assurance/Components/KMAC/Results/Tests/QSC-KMAC-FUNC-011.json) and [QSC-KMAC-FUNC-012](../../Assurance/Components/KMAC/Results/Tests/QSC-KMAC-FUNC-012.json) each passed twice for fragmented KMAC256 updates and the KMACXOF256 output cases. |
| Scalar checks | All 8 timing targets stayed below the detection threshold. CBMC verified 8 bounded C targets and BINSEC examined 8 compiled targets. |

## 4. Final technical security assessment

The tested interfaces preserved tag computation across the covered update schedules and produced the expected extendable output. These results establish implementation agreement within the tested profiles and leave the security of protocols using those tags to separate analysis.

No parallel KMACXOF interface was evaluated. The scalar timing and formal results cannot establish behaviour for every accelerated build. Dedicated fuzzing, branch analysis and wider binary verification remain separate obligations.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/KMAC/README.md) · [Technical analysis](../../Assurance/Components/KMAC/Analysis/README.md) · [Coverage](../../Assurance/Components/KMAC/Results/coverage.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/KMAC/Results/README.md) · [Scalar results](../../Assurance/Components/KMAC/Results/results.json) · [Hosted results](../../Assurance/Components/KMAC/Results/supplemental-qualification.json) · [Artifact register](../../Assurance/Components/KMAC/Results/artifacts.json) · [Hosted core](../../Assurance/Components/Keccak/Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json) · [Hosted platforms](../../Assurance/Components/Keccak/Results/Supplemental/platform-qualification.json) |
| Recorded runs | [50665139699](https://github.com/QRCS-CORP/QSC/actions/runs/50665139699) · [50681641891](https://github.com/QRCS-CORP/QSC/actions/runs/50681641891) |
| Which conclusions apply? | [Claims](../../Assurance/Components/KMAC/Results/claims.json) · [Method applicability](../../Assurance/Components/KMAC/Results/applicability.json) · [Dependencies](../../Assurance/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
