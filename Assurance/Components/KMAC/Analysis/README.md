# KMAC and KMACXOF message authentication — technical assessment

KMAC lets two parties with the same key check a message using an authentication tag. The agreed output mode and length are part of that calculation. The 820 groups belong to the Keccak total. The report identifies the standard variants and the separate QRCS extensions.

[Read the KMAC assessment](../../../../Assurance-Reports/Components/KMAC.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L239)

[Component report](../README.md) · [Coverage](../Results/coverage.json) · [Execution index](../Results/README.md) · [Supplemental qualification](../Results/supplemental-qualification.json)

**Disposition:** Accepted within the tested construction, interface and core configuration scope.

## Functional correspondence and diagnostics

KMAC128/256 and KMACXOF128/256 (SP 800-185); QSC KMAC512 and KMACXOF512 extensions. Fixed-output and XOF reference correspondence, incremental processing, supported key/customization/output matrices and equal-length fixed-output four- and eight-lane equivalence. No parallel KMACXOF export is claimed. All 820/820 hosted named group executions passed (460 core and 360 supplemental). Historical 11,092 registered deterministic subcases remain independently traceable. The inspected source identities preserve source-scoped historical evidence; actual runtime flags establish applicability to the current core configurations.

## Coverage and compiled lifecycle

| Shared compiled inventory | Functions | Lines | Branch observations |
|---|---:|---:|---:|
| historical GCC scalar | 61/61 (100.00%) | 3,266/3,273 (99.79%) | 828/1,464 (56.56%) |
| hosted GCC AVX2 | 69/69 (100.00%) | 3,727/3,735 (99.79%) | 922/1,584 (58.21%) |
| hosted GCC AVX512 | 76/76 (100.00%) | 4,351/4,360 (99.79%) | 1,032/1,736 (59.45%) |
| hosted GCC ARM64 NEON | 69/69 (100.00%) | 3,542/3,549 (99.80%) | 851/1,488 (57.19%) |
| hosted GCC ARM64 SHA3 extension | 69/69 (100.00%) | 3,328/3,335 (99.79%) | 856/1,496 (57.22%) |
| hosted GCC ARM64 portable | 61/61 (100.00%) | 3,266/3,273 (99.79%) | 828/1,464 (56.56%) |

This table describes separate shared compiled inventories. Historical component-selected denominators remain in [coverage.json](../Results/coverage.json). Five linked Linux x64 instruction inspections and three MSVC object-level inspections corroborate reset and secure erasure operations; two ARM64 object relocation checks corroborate the erasure call structure. The compiled-code evidence establishes the inspected lifecycle properties at the recorded entry points. [Exact artifact and member identities](../../Keccak/Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json).

## Statistical and formal analysis

8 historical measured timing targets; 8 bounded CBMC targets with 40,200 successful reported property-check outcomes; 8 relational BINSEC targets. Historical timing observations, measurement controls and model constraints are retained. The results apply to the original scalar environments and selected models. The shared historical static analyzer observations are available in the SHA3 analysis evidence.

## Platform qualification and analytical scope

The [platform qualification](../../Keccak/Results/Supplemental/PlatformQualification.md) adds 360/360 passing group executions for this construction, giving 820/820 across eighteen hosted profiles. Additional ARM coverage and actual MSBuild library linkage are documented in the platform report. Statistical and formal results above retain their scalar model scope; the shared acceptance register records the native timing, dedicated fuzzing, branch-feasibility and broader formal/binary analysis disciplines separately.

## Original analytical evidence

- [Original analysis JSON](../../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-analysis/results.json)
- [QSC-KMAC-COV-001](../Results/Tests/QSC-KMAC-COV-001.json)
- [QSC-KMAC-BINARY-001](../Results/Tests/QSC-KMAC-BINARY-001.json)

[Original supplemental artifact index](../../Keccak/Results/Supplemental/archive-index.json) · [Shared supplemental evidence](../../Keccak/Results/Supplemental/README.md)
