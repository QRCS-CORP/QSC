# QSC consolidated release qualification and publication

The release review asked whether a reader could trace the published conclusions to the implementation, build and measured outcome. It also identified the technical decisions that still belong to a product release.

All 34 subjects completed the work registered for their campaigns. The catalogue preserves the component decisions, including native-only results, separate analytical obligations and limits on transferring evidence to other builds. See the [reader assessment](../../../../Assurance-Reports/Reviews/ReleaseQualification.md) and [current qualification decisions](../../../../Assurance-Reports/Reviews/StatusReconciliation.md).

QRCS Corporation | Engineering Assurance

## Qualification basis

This assessment consolidates the registered QSC assurance evidence at publication baseline `a47772e855654aa5dcb58a5469e1992d2209eed4`. Component-specific reports remain the authoritative technical accounts of the evaluated revisions, profiles, methods and results. The [master assurance catalogue](../../../README.md) provides component acceptance accounts and the compiler and platform qualification matrix. The [current qualification status register](../../../qualification-status.json) and [lifecycle reconciliation](../StatusReconciliation/README.md) establish the subsequent component publication state, source continuity and archive-retention disposition. This report retains the original work-package counts.

## Consolidated evidence

| Work package | Recorded achievement | Acceptance scope |
|---|---|---|
| QSA-C01 | Production inventory of 181 source units | Inventory baseline |
| QSA-C02 | Foundational infrastructure qualification records | Retained component evidence |
| QSA-C03 | 23 distinct coverage records reconciled across 33 catalogue entries | Registered coverage measurements |
| QSA-C04 | HQC historical native qualification: 18 successful jobs | Recorded HQC profiles; McEliece and Falcon held for separate campaigns |
| QSA-C05 | 181 production source identities verified; 158 qualification source identities reconciled | Source baseline and initial review |
| QSA-C06 | 76 document records, 233 test records and 509 structured observations verified | Registered analytical evidence |
| QSA-C07 | 272 distinct files, 289 claims and 88 dependency relationships reconciled | Registered design and protocol evidence |
| QSA-C08 | 34 component-level publications reviewed; evidence links and report integrity reconciled | Consolidated publication review |

The counts describe the units assessed in each campaign. Related records can refer to shared execution artifacts; these counts are not additive measures of unique tests or library-wide coverage.

## Qualification and release criteria

The component catalogue records functional, interoperability, instrumented execution, coverage and analytical results for the supported evaluated configurations. The existing [coverage reconciliation](../CoverageReconciliation/README.md), [implementation review](../ImplementationReview/README.md), [analytical evidence reconciliation](../AnalyticalReview/README.md) and [design and protocol review](../DesignProtocolReview/README.md) preserve the applicable evidence and further acceptance criteria. The [HQC qualification reconciliation](../HQCNativeQualification/README.md) records the native campaign.

Release-level technical acceptance remains contingent on the engineering dispositions defined in these registers, including complete cross-configuration coverage accounting, completion of the source review, analytical and design acceptance, and applicable dependency acceptance. Component qualification results remain valid for their recorded scopes. This publication review involved no new cryptographic execution.

## Publication review

The component literature review applied QRCS-CLIPS to every component-level README in the registered catalogue and the shared Keccak family report. The review preserved quantitative results, method settings, evaluated scopes and material qualification conditions. Eight reports were revised, comprising four targeted editorial revisions and four archive-link repairs. The review corrected 97 archive references and five AES section links in the master catalogue. The remaining 26 component reports were retained without revision. The 34 report identities and review dispositions are recorded in the [component literature audit](component-readme-audit.json).

Evidence paths were reconciled against the repository-present manifest and section anchors against the reviewed README texts. This initial review covered component-level reports. The subsequent [Assurance-wide literature audit](assurance-readme-audit.json) extends the review to every README registered in the repository-present manifest, including Results, Analysis, Design, shared reports and original primary-evidence READMEs. Original execution records retain their original text and digests. External destinations and source-tree references are outside the link verification scope.

The [editorial reconciliation](editorial-reconciliation.json) aligns public reports with the accepted implementation results and recorded analytical scope. The updated master claim register reproduces every originating component status; the additional Keccak platform campaign is incorporated into the family and component summaries. Original execution and design-review records retain their source identities and dispositions.

## Evidence and integrity

- [Release assessment register](release-assessment.json)
- [Current qualification status](../../../qualification-status.json)
- [Qualification and evidence lifecycle](../StatusReconciliation/README.md)
- [Component literature audit](component-readme-audit.json)
- [Component catalogue and compiler/platform matrix](../../../README.md)
- [Machine-readable assurance catalogue](../../../index.json)
- [Claim register](../../../claims.json)
- [Dependency register](../../../dependency-map.json)
- [Package integrity manifest](SHA256SUMS)
- [Master integrity manifest](../../../SHA256SUMS)

The publication record consolidates the established component qualification evidence and identifies the scope of further engineering acceptance. The evidence package supports review of the recorded results and their provenance.
