# RCS authenticated encryption

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/RCS/Results/README.md) · [Results](../../Assurance/Components/RCS/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**The tested RCS implementations agreed with the independent record reference across 26 compiler, backend and round profiles.** For applications that stream records, agreement depends on both peers using the same call boundaries and authentication checkpoints.

RCS protects a stream of records. The sending and receiving applications must agree on where each call ends and when to check the authentication tag.

[Qualification decision](../../Assurance/qualification-status.json#L290) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

RCS-256 uses 14 or 22 rounds and RCS-512 uses 21 or 30. Each uses 32-byte blocks, a 256-bit counter, separate derived material for the block transform and KMAC, and a full authentication tag.

| QSA-04 | Evaluated configuration |
|---|---|
| Revisions | Production [6b9f223b](https://github.com/QRCS-CORP/QSC/commit/6b9f223b84b0614557d4051892786a0fcdbaa914) · Original package [f12f3772](https://github.com/QRCS-CORP/QSC/commit/f12f377271481e325e2c2d1a5511e1a521400442) |
| Platforms and builds | The 26 profiles span scalar, AES-NI, VAES and ARM implementations. Release and instrumented builds account for 52 executions across those profiles. |

John G. Underhill designed RCS. The [Lean 4 report](../Lean4/RCS.md) and [shared function proofs](../Lean4/Integration.md) describe the mathematical model at [58fcb80](https://github.com/QRCS-CORP/QSC/tree/58fcb80c538a777565c114372eb74ced3dc500fe). The measurements below use the production revision in the table.

## 2. How the review evaluated the implementation

Known-answer records fix expected bytes. Independent records exercise the derivation and record sequence together. Bounded C checks address specified erasure and transform properties, while binary comparisons examine selected compiled paths.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Record agreement | The campaign completed 1,040 known-answer executions, 2,912 independent reference-record executions and 260 named functional and state groups. |
| State and robustness | The retained runs include 2,048 transactions on independent contexts and 200,000 fuzz executions. |
| Timing | Across 7,998,240 target observations the largest absolute t statistic was 4.297904. The recorded screens stayed below their decision threshold. |
| Source and binary contracts | Six CBMC target executions produced 38,838 successful property checks. BINSEC verified four selected targets. |

## 4. Final technical security assessment

The reference comparisons support correct authenticated records across the tested profiles. The design proof explains why agreed schedules matter. A 32-byte payload consumes one counter in one call and two counters when split into calls of 1 and 31 bytes.

Use disjoint counter ranges, protect the public schedule and prevent replay. Withhold pending plaintext until the full tag verifies. The conditional bounds retain separate assumptions for fresh and continuing authentication. Wider design bounds, whole-program binary semantics and author review remain separate decisions.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/RCS/README.md) · [Technical analysis](../../Assurance/Components/RCS/Analysis/CLOSEOUT-STATUS.md) · [Design basis](../../Assurance/Components/RCS/Design/README.md) · [Extended review](../../Assurance/Components/RCS/Extended-Analysis/README.md) · [Coverage](../../Assurance/Components/RCS/Results/coverage.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/RCS/Results/README.md) · [Results](../../Assurance/Components/RCS/Results/results.json) · [Artifact register](../../Assurance/Components/RCS/Results/artifacts.json) · [Retention inventory](../../Assurance/Components/RCS/Results/retention-inventory.json) · [Supplemental artifacts](../../Assurance/Components/RCS/Results/supplemental-artifacts.json) |
| Recorded runs | [48855734450](https://github.com/QRCS-CORP/QSC/actions/runs/48855734450) · [48726682448](https://github.com/QRCS-CORP/QSC/actions/runs/48726682448) · [48728017571](https://github.com/QRCS-CORP/QSC/actions/runs/48728017571) · [48725461410](https://github.com/QRCS-CORP/QSC/actions/runs/48725461410) · [49020494824](https://github.com/QRCS-CORP/QSC/actions/runs/49020494824) |
| Which conclusions apply? | [Claims](../../Assurance/Components/RCS/Results/claims.json) · [Method applicability](../../Assurance/Components/RCS/Results/applicability.json) · [Dependencies](../../Assurance/Components/RCS/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
