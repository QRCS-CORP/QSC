# AES — technical security assessment and review disposition

AES encrypts fixed-size blocks. The selected mode determines how a caller processes a longer message and, in authenticated modes, checks whether it changed. QRCS accepted the automated checks on the measured builds. The result applies to the mode, implementation and instruction set named in each record.

[Read the AES assessment](../../../../Assurance-Reports/Components/AES.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L44)

[Component report](../README.md) · [Execution evidence](../Results/README.md) · [Claims](../Results/claims.json)

## Current analytical assessment

The current source-pinned campaign completed six workflows and 26 intended jobs across eleven compiler/backend profiles. All 764 release and sanitizer named group executions passed. All 58 production timing target/profile executions remained below threshold 10 (maximum absolute t-statistic 3.621476); all 18 synthetic timing controls qualified. Eight distinct CBMC and eight distinct BINSEC production target IDs have verified results. The current GCC core and extended scalar analyzer executions recorded zero diagnostics.

The current core CBMC workflow retains replacement solver evidence for seven core target IDs; the alternate HBA verification retains the eighth. The earlier round-key diagnostic was not reproduced in the current analyzer executions. Historical records preserve their original identities.

[Current workflow evidence](../Results/README.md#current-qualification-executions)

## Historical implementation assessment

The recorded qualification combines independent reference comparisons, instrumented execution, coverage, statistical timing, bounded verification and relational executable verification. Functional agreement is established for the registered mode and backend contracts. The timing campaign recorded a maximum absolute production t-statistic of 4.583 against a threshold of 10. Eight CBMC and eight BINSEC target IDs have verified results within their respective recorded models.

The standardized AES design and mode references are FIPS 197, SP 800-38A and SP 800-38D. HBA and CTR-LE have separate reference contracts. The implementation campaign evaluates those contracts; construction-level mathematical claims are governed by their design evidence.

## Engineering evidence

- [Core analyzer and coverage results](../Results/Primary/16361454165/qsa-aes-analysis/results.json)
- [Core static analysis](../Results/Tests/QSC-AES-STATIC-001.json)
- [Extended static analysis](../Results/Tests/QSA-03B-STATIC.json)
- [Core coverage](../Results/Tests/QSC-AES-COV-001.json)
- [Extended coverage](../Results/Tests/QSA-03B-COVERAGE.json)
- [Core binary inventory](../Results/Tests/QSC-AES-BINARY-001.json)
- [Extended binary inventories](../Results/Tests/QSA-03B-BINARY.json)

## Qualification disposition and evidence reconciliation

The current source-pinned qualification campaign is accepted for its recorded execution scope. The current GCC analyzer executions recorded zero diagnostics. The earlier diagnostic is retained as historical evidence at its original revision; the current analyzer results provide the disposition for the evaluated configuration. The current core CBMC workflow retains supplemental solver evidence for seven core production target IDs, and alternate HBA verification supplies the eighth. Historical verification transcripts remain preserved with their original execution identities.

The historical forensic inventory records 25 AES evidence paths absent at their registered locations. Archival reconciliation tracks those historical identities separately from the accepted current executions and their retained evidence.

Release-level analytical acceptance retains the applicable comprehensive semantic review and current-release dependency correspondence tracked in the engineering registers. These activities are distinct from the completed automated qualification campaign.

[Central integrity register](../../../integrity-review.json) · [Historical checksum register](../../../legacy-primary-delivery.SHA256SUMS) · [Dependency register](../../../dependency-map.json)
