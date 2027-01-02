# QSC release qualification and publication

[QSC assurance](../README.md) · [Release decision](../../Assurance/Common/Reports/ReleaseQualification/release-assessment.json) · [Subject status](StatusReconciliation.md)

**QRCS completed the publication review and made the component evidence available for inspection. Broader technical release acceptance remains pending.** The recorded results support the specific properties, revisions and configurations identified by each component. A release decision also requires the outstanding cross-component assessments below.

The release review asked whether a reader could trace the published conclusions to the implementation, build and measured outcome. It also identified the technical decisions that still belong to a product release.

All 34 subjects completed the work registered for their campaigns. The catalogue preserves the component decisions, including native-only results, separate analytical obligations and limits on transferring evidence to other builds.

## What the release review established

The consolidated review used [publication baseline a47772e](https://github.com/QRCS-CORP/QSC/commit/a47772e855654aa5dcb58a5469e1992d2209eed4). The work packages each answer a different question.

| Work package | Evidence | Conclusion |
|---|---|---|
| QSA-C01 | [Production inventory](ImplementationReview.md) | 181 production C files define the implementation review population. |
| QSA-C02 | [Foundational services](../../Assurance/README.md#foundation-and-system-services) | The component records identify the utility, threading, networking and provider contracts exercised by the campaigns. |
| QSA-C03 | [Code coverage](CoverageReconciliation.md) | QRCS located all 23 distinct coverage records in a 33-subject snapshot. Measurements retain their own build configurations. |
| QSA-C04 | [HQC native qualification](HQCNativeQualification.md) | All 18 jobs passed. Classic McEliece and Falcon have separate deferred campaigns. |
| QSA-C05 | [Implementation review](ImplementationReview.md) | All 181 source identities matched. QRCS linked 158 to applicable qualification source revisions. |
| QSA-C06 | [Analytical review](AnalyticalReview.md) | 76 documents and 233 test records account for 509 individual observations across several methods. |
| QSA-C07 | [Design and protocol review](DesignProtocolReview.md) | The review verified 272 distinct files and reconciled 289 claims and 88 dependency relationships in its snapshot. |
| QSA-C08 | [Component publication review](../../Assurance/Common/Reports/ReleaseQualification/component-readme-audit.json) | The review covered 34 reports, including the shared Keccak family report. |

The [published catalogue](StatusReconciliation.md) subsequently recorded 34 subjects, 1,247 stable test identifiers, 291 claims and 92 dependency relationships. The earlier review populations remain useful because they identify exactly which records each decision covered.

## What remains for release acceptance

| Decision | Evidence needed for the broader conclusion |
|---|---|
| Coverage across configurations | Map executable lines and branches to compatible source identities and explain unmeasured paths across the release configurations. |
| Production implementation | Complete the semantic assessment of the applicable source contracts, including arithmetic, object lifetimes, state changes and portability. |
| Analytical and design claims | Resolve the outstanding properties and assumptions for the named component and intended use. Distinguish completed property checks from measurements or extracted instructions. |
| Dependencies | Establish that the selected backend, build and caller satisfy the conditions attached to each inherited property. |

The [technical assessment guide](TechnicalSecurity.md) shows how these decisions apply to a component. The [status register](../../Assurance/qualification-status.json) identifies the additional work for each subject. External independent certification has its own commercial qualification process.

## Publication record

The component review covered the technical scope, methods, reported measurements and acceptance conditions. The [wider literature audit](../../Assurance/Common/Reports/ReleaseQualification/assurance-readme-audit.json) covered 134 registered README files, including 38 original primary records. The audit retains four unresolved relative references in the archived Keccak execution summary. Use the [Keccak family report](../Components/Keccak.md) to locate the published family evidence. The audit excluded external destinations and source-tree references from its link checks.

The [editorial record](../../Assurance/Common/Reports/ReleaseQualification/editorial-reconciliation.json) connects the publication to the original evidence and status decisions. The retained records preserve the historical text, checksums and revision identities.

[Original release report](../../Assurance/Common/Reports/ReleaseQualification/README.md) · [Release checksums](../../Assurance/Common/Reports/ReleaseQualification/SHA256SUMS) · [Evidence manifest](../../Assurance/SHA256SUMS) · [Claims](../../Assurance/claims.json) · [Dependencies](../../Assurance/dependency-map.json)
