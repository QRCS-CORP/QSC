# SHA-3 and Keccak-f[1600] — technical assessment

SHA-3 turns a message into a fixed-length digest. An application should get the same bytes whether it supplies the message at once or in several updates. The 492 executions are part of the Keccak family total. The report distinguishes standard digest lengths from QRCS extensions.

[Read the SHA3 assessment](../../../../Assurance-Reports/Components/SHA3.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L86)

[Component report](../README.md) · [Coverage](../Results/coverage.json) · [Execution index](../Results/README.md) · [Supplemental qualification](../Results/supplemental-qualification.json)

**Disposition:** Accepted within the tested construction, interface and core configuration scope.

## Functional correspondence and diagnostics

SHA3-256 and SHA3-512 (FIPS 202); QSC SHA3-128 extension; compact and unrolled 24-round Keccak-f[1600]. Independent digest and permutation references, one-shot/incremental and full-block operations, supported state lifecycle and disposal. SHA3-224 and SHA3-384 are not exposed by the evaluated interface. All 492/492 hosted named group executions passed (276 core and 216 supplemental). Historical 534 registered deterministic subcases remain independently traceable. The inspected source identities preserve source-scoped historical evidence; actual runtime flags establish applicability to the current core configurations.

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

4 historical measured timing targets; 4 bounded CBMC targets with 19,080 successful reported property-check outcomes; 2 relational BINSEC targets. Historical timing observations, measurement controls and model constraints are retained. The results apply to the original scalar environments and selected models. The shared historical static analyzer observations are available in the SHA3 analysis evidence.

## Platform qualification and analytical scope

The [platform qualification](../../Keccak/Results/Supplemental/PlatformQualification.md) adds 216/216 passing group executions for this construction, giving 492/492 across eighteen hosted profiles. Additional ARM coverage and actual MSBuild library linkage are documented in the platform report. Statistical and formal results above retain their scalar model scope; the shared acceptance register records the native timing, dedicated fuzzing, branch-feasibility and broader formal/binary analysis disciplines separately.

## Original analytical evidence

- [Original analysis JSON](../../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-analysis/results.json)
- [Original analysis JSON](../../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/static/results.json)
- [QSC-SHA3-STATIC-001](../Results/Tests/QSC-SHA3-STATIC-001.json)
- [QSC-SHA3-COV-001](../Results/Tests/QSC-SHA3-COV-001.json)
- [QSC-SHA3-BINARY-001](../Results/Tests/QSC-SHA3-BINARY-001.json)

[Original supplemental artifact index](../../Keccak/Results/Supplemental/archive-index.json) · [Shared supplemental evidence](../../Keccak/Results/Supplemental/README.md)
