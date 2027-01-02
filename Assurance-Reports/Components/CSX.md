# CSX-512 authenticated stream encryption

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/CSX/Results/README.md) · [Results](../../Assurance/Components/CSX/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**All 42 qualification jobs passed for the 20-round and 40-round configurations.** The two configurations share the same key derivation rule, so a caller changing the round count must also keep the key domains separate.

CSX encrypts data in successive calls and authenticates the selected record history. A receiver needs the same round profile, record boundaries and verification points as the sender.

[Qualification decision](../../Assurance/qualification-status.json#L321) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

CSX uses a 512-bit key, a 128-bit counter and 128-byte stream blocks. The 20-round and 40-round profiles derive distinct cipher and MAC slices within each request and authenticate with a 64-byte KMAC tag.

| QSA-05A | Evaluated configuration |
|---|---|
| Revisions | Production [023889ab](https://github.com/QRCS-CORP/QSC/commit/023889ab3573c1be6fb4bb340aa5bbe59f4fa407) · Qualification [790011eb](https://github.com/QRCS-CORP/QSC/commit/790011eb05074eb730762c8672cc06242c7370d7) |
| Platforms and builds | The 22 scalar, AVX2, AVX-512 and ARM64 profiles each supplied a release and an instrumented execution. The retained review also identifies the Linux instruction bytes and the Windows release maps. |

John G. Underhill designed CSX. The [Lean 4 report](../Lean4/CSX.md) and [shared function proofs](../Lean4/Integration.md) describe the mathematical model at [58fcb80](https://github.com/QRCS-CORP/QSC/tree/58fcb80c538a777565c114372eb74ced3dc500fe). The measurements below use the production revision in the table.

## 2. How the review evaluated the implementation

Chained records test continued use of a context. Independent record calculations check the output at the same call boundaries. Control cases distinguish a successful relational check on the binary from a harness that could never detect a difference.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Known answers and references | The 44 builds produced 88 chained known-answer executions and 1,232 independent reference-record executions. The campaign recorded 220 named functional and state groups. |
| Robustness | The qualification included 200,000 fuzz executions and 1,024 independent-context transactions. |
| Timing | Four jobs recorded 7,998,240 target observations. The maximum absolute t statistic was 2.796936, below the registered threshold. |
| Bounded and binary evidence | The four CBMC jobs yielded 19,344 successful property checks. Both BINSEC targets verified and the controls behaved as expected. |

## 4. Final technical security assessment

The measurements support record agreement and context handling on the tested builds. The design model distinguishes the reversible mixing steps from the keyed stream after word addition. Security estimates must concern that final stream at the actual round count.

Keep counter ranges disjoint and protect the record boundaries. Filter replays and release plaintext only after the full tag verifies. Numerical guarantees for key derivation, the selected keystream and authentication across checkpoints remain conditional. The binary review covers selected paths.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/CSX/README.md) · [Technical analysis](../../Assurance/Components/CSX/Analysis/SEMANTIC-REVIEW.md) · [Extended review](../../Assurance/Components/CSX/Extended-Analysis/README.md) · [Coverage](../../Assurance/Components/CSX/Results/coverage.json) · [Performance](../../Assurance/Components/CSX/Results/performance.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/CSX/Results/README.md) · [Results](../../Assurance/Components/CSX/Results/results.json) · [Artifact register](../../Assurance/Components/CSX/Results/artifacts.json) · [Retention inventory](../../Assurance/Components/CSX/Results/retention-inventory.json) |
| Recorded runs | [49054036048](https://github.com/QRCS-CORP/QSC/actions/runs/49054036048) |
| Which conclusions apply? | [Claims](../../Assurance/Components/CSX/Results/claims.json) · [Method applicability](../../Assurance/Components/CSX/Results/applicability.json) · [Dependencies](../../Assurance/Components/CSX/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
