# SHA-3 hashing and the Keccak permutation

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/SHA3/Results/README.md) · [Scalar results](../../Assurance/Components/SHA3/Results/results.json) · [Hosted results](../../Assurance/Components/SHA3/Results/supplemental-qualification.json) · [Assessment](#4-final-technical-security-assessment)

**Both implementations of the 24-round Keccak permutation matched the independent reference.** The tested SHA-3 interfaces produced the expected digests when callers supplied a message in one operation or in parts.

SHA-3 turns a message into a fixed-length digest. An application should get the same bytes whether it supplies the message at once or in several updates.

[Qualification decision](../../Assurance/qualification-status.json#L86) · Accepted for the recorded construction and platform scope.

## 1. Qualification scope

The byte-oriented interface covers FIPS 202 SHA3-256 and SHA3-512, the QSC SHA3-128 extension, and compact and unrolled versions of Keccak-f[1600]. The evaluated interface omits SHA3-224 and SHA3-384.

| QSA-01 | Evaluated configuration |
|---|---|
| Revisions | Scalar analysis [9f152147](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880) · Hosted core [867b83da](https://github.com/QRCS-CORP/QSC/commit/867b83da22e208113b409a0ec67adbc2f5f97fdf) · Hosted platforms [e75a1af6](https://github.com/QRCS-CORP/QSC/commit/e75a1af6fd2ec58b138da176a0e74cfd1d051b4e) |
| Platforms and builds | The 18 hosted profiles included Linux GCC and Clang on x86-64 and ARM64, and Windows MSVC on x86-64. The earlier timing and formal checks used the Linux GCC scalar build. |

[Keccak family results](Keccak.md) show how the four constructions share the hosted builds. The [Lean 4 specification](../Lean4/Primitives.md) explains the corresponding mathematical operations.

## 2. How the review evaluated the implementation

The review compared permutation states before checking final digests. This separates round computation from message handling. Full blocks, incremental updates near block boundaries and disposal checks exercised the lifetime of a hash context.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Hosted execution | All 492 group executions passed across 18 profiles, including 216 in the supplemental platform campaign. Sanitizers reported no diagnostics. |
| Permutation states | In the earlier scalar campaign, [QSC-SHA3-FUNC-001](../../Assurance/Components/SHA3/Results/Tests/QSC-SHA3-FUNC-001.json) and [QSC-SHA3-FUNC-002](../../Assurance/Components/SHA3/Results/Tests/QSC-SHA3-FUNC-002.json) each passed twice for the compact and unrolled forms respectively. |
| Context handling | [QSC-SHA3-FUNC-006](../../Assurance/Components/SHA3/Results/Tests/QSC-SHA3-FUNC-006.json) and [QSC-SHA3-FUNC-009](../../Assurance/Components/SHA3/Results/Tests/QSC-SHA3-FUNC-009.json) each passed both scalar executions, covering incremental SHA3-256 boundaries and context disposal respectively. |
| Scalar checks | No timing target crossed the detection threshold in 4 executions. CBMC verified 4 bounded C targets and BINSEC checked 2 compiled targets. |

## 4. Final technical security assessment

These results support digest agreement for the tested standard profiles and separate reference agreement for SHA3-128. The review linked the earlier scalar and hosted source revisions by confirming that all 10 relevant implementation, dependency and configuration files matched.

Acceptance covers byte inputs and the 24-round permutation. Timing on accelerated implementations, dedicated fuzzing, review of unexecuted branches and broader verification of compiled behaviour remain outside the demonstrated scope.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/SHA3/README.md) · [Technical analysis](../../Assurance/Components/SHA3/Analysis/README.md) · [Coverage](../../Assurance/Components/SHA3/Results/coverage.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/SHA3/Results/README.md) · [Scalar results](../../Assurance/Components/SHA3/Results/results.json) · [Hosted results](../../Assurance/Components/SHA3/Results/supplemental-qualification.json) · [Artifact register](../../Assurance/Components/SHA3/Results/artifacts.json) · [Hosted core](../../Assurance/Components/Keccak/Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json) · [Hosted platforms](../../Assurance/Components/Keccak/Results/Supplemental/platform-qualification.json) |
| Recorded runs | [50665139699](https://github.com/QRCS-CORP/QSC/actions/runs/50665139699) · [50681641891](https://github.com/QRCS-CORP/QSC/actions/runs/50681641891) |
| Which conclusions apply? | [Claims](../../Assurance/Components/SHA3/Results/claims.json) · [Method applicability](../../Assurance/Components/SHA3/Results/applicability.json) · [Dependencies](../../Assurance/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
