# AES — technical security assessment and review disposition

[Component report](../README.md) · [Execution evidence](../Results/README.md) · [Claims](../Results/claims.json)

## Implementation assessment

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
| GCC round-key diagnostic at `aes.c:2905` | Original diagnostic and three repeated diagnostics in each extended scalar HBA configuration retained; technical disposition open | Reconcile initialization contracts and analyzer findings against the applicable source. |
| Original CBMC solver artifacts | Six core targets have retained CI transcript results; corrected CTR artifact retained | Recover original artifacts or retain explicitly identified supplemental verification. |
| Historical evidence paths | 25 AES paths absent at their registered locations in the forensic inventory | Recover or supersede with traceable evidence. |
| Release binary semantics | Disassembly and selected relational verification retained | Complete applicable semantic review. |
| Current-release inheritance | Source/header/build dependency reconciliation outstanding | Establish correspondence and dependency acceptance for the release. |

The analyzer diagnostic remains unresolved; it is not classified as a confirmed defect or a false positive. No production change or suppression is recorded by this publication revision.

[Central integrity register](../../../integrity-review.json) · [Historical checksum register](../../../legacy-primary-delivery.SHA256SUMS) · [Dependency register](../../../dependency-map.json)
