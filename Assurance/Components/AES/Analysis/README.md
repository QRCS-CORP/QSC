# AES — technical security assessment and review disposition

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

## Outstanding acceptance obligations

| Item | Recorded disposition | Required closure |
|---|---|---|
| GCC round-key diagnostic at `aes.c:2905` | Historical diagnostic retained; zero diagnostics in current analyzer executions | Reconcile initialization contracts and analyzer findings against the applicable source. |
| Original CBMC solver artifacts | Current core verification retains replacement solver evidence; historical transcripts preserved | Recover original artifacts or retain explicitly identified supplemental verification. |
| Historical evidence paths | 25 AES paths absent at their registered locations in the forensic inventory | Recover or supersede with traceable evidence. |
| Release binary semantics | Disassembly and selected relational verification retained | Complete applicable semantic review. |
| Current-release inheritance | Source/header/build dependency reconciliation outstanding | Establish correspondence and dependency acceptance for the release. |

Current automated execution is accepted. Comprehensive release-binary semantic review, historical evidence reconciliation and current-release dependency applicability remain analytical obligations.

[Central integrity register](../../../integrity-review.json) · [Historical checksum register](../../../legacy-primary-delivery.SHA256SUMS) · [Dependency register](../../../dependency-map.json)
