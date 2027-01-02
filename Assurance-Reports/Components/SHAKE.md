# SHAKE extendable output and stream continuation

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/SHAKE/Results/README.md) · [Scalar results](../../Assurance/Components/SHAKE/Results/results.json) · [Hosted results](../../Assurance/Components/SHAKE/Results/supplemental-qualification.json) · [Assessment](#4-final-technical-security-assessment)

**The tested SHAKE calls kept the output stream aligned when input arrived in pieces or output continued across a block boundary.** Equal-length parallel calls also matched the individual reference streams.

SHAKE produces as many output bytes as the caller requests. A second read must continue at the next byte, even when the first read stopped inside a block.

[Qualification decision](../../Assurance/qualification-status.json#L137) · Accepted for the recorded construction and platform scope.

## 1. Qualification scope

The review covered FIPS 202 SHAKE128 and SHAKE256 plus the QSC SHAKE512 extension. It included single calls, incremental input and output, full-block continuation, and supported four-lane and eight-lane calls.

| QSA-01 | Evaluated configuration |
|---|---|
| Revisions | Scalar analysis [9f152147](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880) · Hosted core [867b83da](https://github.com/QRCS-CORP/QSC/commit/867b83da22e208113b409a0ec67adbc2f5f97fdf) · Hosted platforms [e75a1af6](https://github.com/QRCS-CORP/QSC/commit/e75a1af6fd2ec58b138da176a0e74cfd1d051b4e) |
| Platforms and builds | The 18 hosted profiles included Linux GCC and Clang on x86-64 and ARM64, and Windows MSVC on x86-64. The earlier timing and formal checks used the Linux GCC scalar build. |

[Keccak family results](Keccak.md) show how the four constructions share the hosted builds. The [Lean 4 specification](../Lean4/Primitives.md) explains the corresponding mathematical operations.

## 2. How the review evaluated the implementation

The reviewers varied input and output lengths, divided messages and reads at different positions and compared the bytes with an independent reference. Comparing each parallel lane separately checked whether batches preserved the output for each input.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Hosted execution | All 738 group executions passed across 18 profiles. The instrumented runs reported no sanitizer diagnostics. |
| Continuation | In the scalar campaign, [QSC-SHAKE-FUNC-008](../../Assurance/Components/SHAKE/Results/Tests/QSC-SHAKE-FUNC-008.json) and [QSC-SHAKE-FUNC-009](../../Assurance/Components/SHAKE/Results/Tests/QSC-SHAKE-FUNC-009.json) each passed twice for SHAKE256 full-block continuation and fragmented input and output. |
| Parallel calls | [QSC-SHAKE-FUNC-011](../../Assurance/Components/SHAKE/Results/Tests/QSC-SHAKE-FUNC-011.json) and [QSC-SHAKE-FUNC-012](../../Assurance/Components/SHAKE/Results/Tests/QSC-SHAKE-FUNC-012.json) each passed twice for the four-lane and eight-lane SHAKE256 scalar fallback paths. The hosted checks also covered supported native paths. |
| Scalar checks | All 7 timing targets stayed below the detection threshold. The scalar review included 7 verified CBMC targets and 7 BINSEC targets. |

## 4. Final technical security assessment

The results support splitting the tested byte streams across successive calls without losing or repeating output. Agreement for SHAKE512 applies to the QSC extension under its own reference specification.

Parallel acceptance requires equal lengths across lanes and a covered implementation. Accelerated timing, dedicated fuzzing, analysis of remaining branches and wider formal verification require separate evidence.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/SHAKE/README.md) · [Technical analysis](../../Assurance/Components/SHAKE/Analysis/README.md) · [Coverage](../../Assurance/Components/SHAKE/Results/coverage.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/SHAKE/Results/README.md) · [Scalar results](../../Assurance/Components/SHAKE/Results/results.json) · [Hosted results](../../Assurance/Components/SHAKE/Results/supplemental-qualification.json) · [Artifact register](../../Assurance/Components/SHAKE/Results/artifacts.json) · [Hosted core](../../Assurance/Components/Keccak/Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json) · [Hosted platforms](../../Assurance/Components/Keccak/Results/Supplemental/platform-qualification.json) |
| Recorded runs | [50665139699](https://github.com/QRCS-CORP/QSC/actions/runs/50665139699) · [50681641891](https://github.com/QRCS-CORP/QSC/actions/runs/50681641891) |
| Which conclusions apply? | [Claims](../../Assurance/Components/SHAKE/Results/claims.json) · [Method applicability](../../Assurance/Components/SHAKE/Results/applicability.json) · [Dependencies](../../Assurance/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
