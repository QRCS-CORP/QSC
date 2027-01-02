# QMAC message authentication

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/QMAC/Results/README.md) · [Results](../../Assurance/Components/QMAC/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**All 28 jobs passed.** The reference comparisons check the arithmetic and tag bytes. The Lean model explains why an application may process the same message in different chunk sizes without changing the resulting tag.

QMAC authenticates a message that may arrive in several pieces. An application should obtain the same tag for identical inputs even when its read boundaries change.

[Qualification decision](../../Assurance/qualification-status.json#L655) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

The profile uses a 32-byte master key, a 32-byte nonce and a full 32-byte tag. cSHAKE256 derives a field multiplier and a mask from one output stream. QMAC authenticates the padded message and its length. For an empty message, initialize and finalize the stream directly. The legacy one-shot interface requires input.

| QSA-05C | Evaluated configuration |
|---|---|
| Revisions | Production [8d2ed568](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46) · Qualification [fd40722c](https://github.com/QRCS-CORP/QSC/commit/fd40722c5a0a4ca3cd10813a0e35e19ec2455133) |
| Platforms and builds | The recorded matrix includes GCC, Clang and MSVC scalar builds, ARM builds and selected PCLMUL, AVX2 and AVX-512 profiles. The bounded and relational evidence applies to the identified scalar targets. |

John G. Underhill designed QMAC. The [Lean 4 report](../Lean4/QMAC.md) and [shared function proofs](../Lean4/Integration.md) describe the mathematical model at [58fcb80](https://github.com/QRCS-CORP/QSC/tree/58fcb80c538a777565c114372eb74ced3dc500fe). The measurements below use the production revision in the table.

## 2. How the review evaluated the implementation

The campaign compares field multiplication and full tags with reference calculations. It also checks state transitions and termination at block boundaries. The arithmetic review treats the reduction step and the full authentication argument separately.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Execution | 78 named groups passed. All 28 primary archive digests matched and 554 internal manifest entries were checked. |
| Field update | Three timing executions supplied 3,149,307 observations. The largest absolute t statistic was 2.037923. |
| Complete tag | Three further timing executions supplied 3,149,307 observations. The largest absolute t statistic was 3.282127. Neither screen detected a difference under its decision rule. |
| Model checks | [QSA-QMAC-BMC-001](../../Assurance/Components/QMAC/Results/Tests/QSA-QMAC-BMC-001.json) and [QSA-QMAC-BMC-002](../../Assurance/Components/QMAC/Results/Tests/QSA-QMAC-BMC-002.json) verified 5,933 and 6,156 property outcomes respectively. The two selected BINSEC targets also verified. |

## 4. Final technical security assessment

The field and framing results support consistent full-width tags across admitted update sequences. An application must issue only one tag per nonce under a master key, even if it changes the customization field, and check the complete tag.

The forgery bound depends on the joint behaviour of the two derived values and the number of verification attempts. The formal design result does not extend the selected binary checks to all implementations. Wider semantic review, paper reconciliation and acceptance of the underlying functions remain separate.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/QMAC/README.md) · [Technical analysis](../../Assurance/Components/QMAC/Analysis/README.md) · [Design basis](../../Assurance/Components/QMAC/Design/README.md) · [Coverage](../../Assurance/Components/QMAC/Results/coverage.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/QMAC/Results/README.md) · [Results](../../Assurance/Components/QMAC/Results/results.json) · [Artifact register](../../Assurance/Components/QMAC/Results/artifacts.json) |
| Recorded runs | [49204590042](https://github.com/QRCS-CORP/QSC/actions/runs/49204590042) |
| Which conclusions apply? | [Claims](../../Assurance/Components/QMAC/Results/claims.json) · [Method applicability](../../Assurance/Components/QMAC/Results/applicability.json) · [Dependencies](../../Assurance/Components/QMAC/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
