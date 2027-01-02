# cSHAKE customizable extendable-output functions — technical assessment

cSHAKE lets an application attach a function name and customization string to a SHAKE-based operation. Both inputs help determine which output the caller receives. These cases form the cSHAKE portion of the shared Keccak campaign. Match the recorded inputs and profile when using the comparisons.

[Read the CSHAKE assessment](../../../../Assurance-Reports/Components/CSHAKE.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L188)

[Component report](../README.md) · [Coverage](../Results/coverage.json) · [Execution index](../Results/README.md) · [Supplemental qualification](../Results/supplemental-qualification.json)

**Disposition:** Accepted within the tested construction, interface and core configuration scope.

## Functional correspondence and diagnostics

cSHAKE128 and cSHAKE256 (SP 800-185); QSC cSHAKE512 extension. Message, function-name and customization-domain reference correspondence, byte-oriented framing, continuation and documented direct-state update. No parallel cSHAKE export is claimed. All 369/369 hosted named group executions passed (207 core and 162 supplemental). Historical 18,228 registered deterministic subcases remain independently traceable. The inspected source identities preserve source-scoped historical evidence; actual runtime flags establish applicability to the current core configurations.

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

6 historical measured timing targets; 6 bounded CBMC targets with 30,066 successful reported property-check outcomes; 6 relational BINSEC targets. Historical timing observations, measurement controls and model constraints are retained. The results apply to the original scalar environments and selected models. The shared historical static analyzer observations are available in the SHA3 analysis evidence.

## Platform qualification and analytical scope

The [platform qualification](../../Keccak/Results/Supplemental/PlatformQualification.md) adds 162/162 passing group executions for this construction, giving 369/369 across eighteen hosted profiles. Additional ARM coverage and actual MSBuild library linkage are documented in the platform report. Statistical and formal results above retain their scalar model scope; the shared acceptance register records the native timing, dedicated fuzzing, branch-feasibility and broader formal/binary analysis disciplines separately.

## Original analytical evidence

- [Original analysis JSON](../../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/primary/qsa-cshake-analysis/results.json)
- [QSC-CSHAKE-COV-001](../Results/Tests/QSC-CSHAKE-COV-001.json)
- [QSC-CSHAKE-BINARY-001](../Results/Tests/QSC-CSHAKE-BINARY-001.json)

[Original supplemental artifact index](../../Keccak/Results/Supplemental/archive-index.json) · [Shared supplemental evidence](../../Keccak/Results/Supplemental/README.md)
