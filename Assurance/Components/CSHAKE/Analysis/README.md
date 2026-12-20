# cSHAKE customizable extendable-output functions — technical assessment

[Component report](../README.md) · [Coverage](../Results/coverage.json) · [Execution index](../Results/README.md) · [Supplemental qualification](../Results/supplemental-qualification.json)

**Disposition:** Accepted within the tested construction, interface and core configuration scope.

## Functional correspondence and diagnostics

cSHAKE128 and cSHAKE256 (SP 800-185); QSC cSHAKE512 extension. Message, function-name and customization-domain reference correspondence, byte-oriented framing, continuation and documented direct-state update. No parallel cSHAKE export is claimed. All 207/207 corrected hosted named group executions passed. Historical 18,228 registered deterministic subcases remain independently traceable. The inspected source identities preserve source-scoped historical evidence; actual runtime flags establish applicability to the current core configurations.

## Coverage and compiled lifecycle

| Shared compiled inventory | Functions | Lines | Branch observations |
|---|---:|---:|---:|
| historical GCC scalar | 61/61 (100.00%) | 3,266/3,273 (99.79%) | 828/1,464 (56.56%) |
| hosted GCC AVX2 | 69/69 (100.00%) | 3,727/3,735 (99.79%) | 922/1,584 (58.21%) |
| hosted GCC AVX512 | 76/76 (100.00%) | 4,351/4,360 (99.79%) | 1,032/1,736 (59.45%) |
| hosted GCC ARM64 NEON | 69/69 (100.00%) | 3,542/3,549 (99.80%) | 851/1,488 (57.19%) |

This table describes separate shared compiled inventories. Historical component-selected denominators remain in [coverage.json](../Results/coverage.json). Five linked Linux x64 instruction inspections and three MSVC object-level inspections corroborate reset and secure erasure operations; two ARM64 object relocation checks corroborate the erasure call structure. These are scoped lifecycle observations, not whole-program semantic proofs. [Exact artifact and member identities](../../Keccak/Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json).

## Statistical and formal analysis

6 historical measured timing targets; 6 bounded CBMC targets with 30,066 successful reported property-check outcomes; 6 relational BINSEC targets. Historical timing observations, measurement controls and model constraints are retained. The results apply to the original scalar environments and selected models. The shared historical static analyzer observations are available in the SHA3 analysis evidence.

## Residual disposition

Optional hosted GCC unrolled and GCC/Clang ARM-SHA3 configurations were not dispatched; GCC unrolled passed locally. Three Visual Studio configuration audits compiled successfully, but their compiler logs did not establish the advertised accelerated architecture settings. Nine core CMake integration builds passed their registered smoke checks. Native timing and broader formal/binary verification, full branch feasibility disposition and dedicated fuzz qualification remain separate obligations. Broader compiled-code semantic review and proof obligations are recorded explicitly in the [shared acceptance register](../../Keccak/Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json). Production source was unchanged by publication.

## Original analytical evidence

- [Original analysis JSON](../../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/primary/qsa-cshake-analysis/results.json)
- [QSC-CSHAKE-COV-001](../Results/Tests/QSC-CSHAKE-COV-001.json)
- [QSC-CSHAKE-BINARY-001](../Results/Tests/QSC-CSHAKE-BINARY-001.json)

[Original supplemental artifact index](../../Keccak/Results/Supplemental/archive-index.json) · [Shared supplemental evidence](../../Keccak/Results/Supplemental/README.md)
