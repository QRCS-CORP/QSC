# cSHAKE customization and output continuation

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/CSHAKE/Results/README.md) · [Scalar results](../../Assurance/Components/CSHAKE/Results/results.json) · [Hosted results](../../Assurance/Components/CSHAKE/Results/supplemental-qualification.json) · [Assessment](#4-final-technical-security-assessment)

**The tested cSHAKE calls produced the expected output for the supplied message, function name and customization string.** The continuation checks also matched the reference across block boundaries.

cSHAKE lets an application attach a function name and customization string to a SHAKE-based operation. Both inputs help determine which output the caller receives.

[Qualification decision](../../Assurance/qualification-status.json#L188) · Accepted for the recorded construction and platform scope.

## 1. Qualification scope

The review covered the byte-oriented cSHAKE128 and cSHAKE256 interfaces in SP 800-185 and the QSC cSHAKE512 extension. It included the documented operation that updates the state directly.

| QSA-01 | Evaluated configuration |
|---|---|
| Revisions | Scalar analysis [9f152147](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880) · Hosted core [867b83da](https://github.com/QRCS-CORP/QSC/commit/867b83da22e208113b409a0ec67adbc2f5f97fdf) · Hosted platforms [e75a1af6](https://github.com/QRCS-CORP/QSC/commit/e75a1af6fd2ec58b138da176a0e74cfd1d051b4e) |
| Platforms and builds | The 18 hosted profiles included Linux GCC and Clang on x86-64 and ARM64, and Windows MSVC on x86-64. The earlier timing and formal checks used the Linux GCC scalar build. |

[Keccak family results](Keccak.md) show how the four constructions share the hosted builds. The [Lean 4 specification](../Lean4/Primitives.md) explains the corresponding mathematical operations.

## 2. How the review evaluated the implementation

Reference cases varied the name, customization, message and output length to check how the implementation encodes each input. Separate tests continued output from an existing state and exercised the direct update operation so that a correct initial result could not mask an incorrect later state.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Hosted execution | All 369 group executions passed across 18 profiles, with no reported sanitizer diagnostics. |
| Input encoding | [QSC-CSHAKE-FUNC-004](../../Assurance/Components/CSHAKE/Results/Tests/QSC-CSHAKE-FUNC-004.json) passed twice in the scalar campaign for combinations of cSHAKE256 messages, customization domains and output lengths. |
| State handling | [QSC-CSHAKE-FUNC-005](../../Assurance/Components/CSHAKE/Results/Tests/QSC-CSHAKE-FUNC-005.json) and [QSC-CSHAKE-FUNC-006](../../Assurance/Components/CSHAKE/Results/Tests/QSC-CSHAKE-FUNC-006.json) each passed twice for cSHAKE256 block continuation and direct state updates respectively. |
| Scalar checks | None of the 6 timing targets crossed the threshold. The review included 6 verified bounded C targets in CBMC and 6 compiled targets in BINSEC. |

## 4. Final technical security assessment

Reference agreement supports the tested treatment of function names and customization strings as distinct inputs. The direct update result applies to the documented QSC state operation, and the 512 profile follows its own extension specification.

The review covers byte inputs and makes no claim for a parallel cSHAKE interface. Timing on accelerated paths, dedicated fuzzing, analysis of unexecuted branches and broader verification of program behaviour remain open.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/CSHAKE/README.md) · [Technical analysis](../../Assurance/Components/CSHAKE/Analysis/README.md) · [Coverage](../../Assurance/Components/CSHAKE/Results/coverage.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/CSHAKE/Results/README.md) · [Scalar results](../../Assurance/Components/CSHAKE/Results/results.json) · [Hosted results](../../Assurance/Components/CSHAKE/Results/supplemental-qualification.json) · [Artifact register](../../Assurance/Components/CSHAKE/Results/artifacts.json) · [Hosted core](../../Assurance/Components/Keccak/Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json) · [Hosted platforms](../../Assurance/Components/Keccak/Results/Supplemental/platform-qualification.json) |
| Recorded runs | [50665139699](https://github.com/QRCS-CORP/QSC/actions/runs/50665139699) · [50681641891](https://github.com/QRCS-CORP/QSC/actions/runs/50681641891) |
| Which conclusions apply? | [Claims](../../Assurance/Components/CSHAKE/Results/claims.json) · [Method applicability](../../Assurance/Components/CSHAKE/Results/applicability.json) · [Dependencies](../../Assurance/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
