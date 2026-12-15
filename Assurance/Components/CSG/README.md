# Cryptographic Sponge Generator (CSG) | QSA-06B

Source baseline: [4889ff080750cbbe490b18253040201a38863736](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Core execution: [run 49419778805](https://github.com/QRCS-CORP/QSC/actions/runs/49419778805), [tested workflow revision](https://github.com/QRCS-CORP/QSC/commit/d923cd0b3b4d5afebcb88b12ff06184f298f2c94). Timing and formal execution: [run 49420158696](https://github.com/QRCS-CORP/QSC/actions/runs/49420158696), [revision](https://github.com/QRCS-CORP/QSC/commit/64b01c72f11f9d311754eed93f84a853b6fcf51b). Selected formal retry: [run 49420478014](https://github.com/QRCS-CORP/QSC/actions/runs/49420478014).

The scoped implementation executions are complete. Full assurance acceptance remains held pending the residual verification and dependency reconciliation recorded in the shared registers.

[Shared execution and test records](../Entropy/Results/README.md) · [Applicability](../Entropy/Results/applicability.json) · [Claims](../Entropy/Results/claims.json) · [Dependency map](../Entropy/Results/dependency-map.json) · [Assurance catalogue](../../README.md)

## Construction and implementation

[CSG source](https://github.com/QRCS-CORP/QSC/blob/4889ff080750cbbe490b18253040201a38863736/Source/QSC/csg.c) · [API and parameters](https://github.com/QRCS-CORP/QSC/blob/4889ff080750cbbe490b18253040201a38863736/Source/QSC/csg.h)

The deterministic interface implements the current candidate XDRBG-256 SHAKE256 profile. The 64-byte evolving state, distinct operation framing, external seed and optional additional input are evaluated separately from ACP-backed automatic reseeding. The strict initialization accepts 48–64 seed bytes; a 32-byte legacy initialization is tracked as a compatibility profile, not represented as strict candidate conformance. The single-operation output limit is 344 bytes and the additional-input limit is 84 bytes. Instances are caller-owned and not shared across concurrent calls.

## Scoped evidence

| Test | Result |
|---|---|
| QSA-CSG-FUNC-001 | 36 independent reference sequences per execution, 720 sequences across 20 generator executions; 1,440 output comparisons matched |
| QSA-CSG-FUNC-002 | Strict seed rejection, compatibility, guarded maximum request, chunking and disposal passed |
| QSA-CSG-FUNC-003 | Automatic initialization and prediction-resistance lifecycle passed |
| QSA-CSG-CT-001 | GCC and Clang scalar screens: 1,049,769 observations each; max absolute t 1.145 and 2.060; controls qualified |
| QSA-CSG-CBMC-001 | Rejected-input, counter and clearing contracts verified after the targeted 512-iteration erasure-loop bound |
| QSA-CSG-CBMC-002 | Selected bounded entire-state disposal contract verified |

Scalar GCC coverage: 126/136 lines, 88/152 branches, 9/10 functions. GCC analyzer: zero warnings. Release disassembly is retained across the nine core profiles. The timing measurements cover the selected fixed-length generation path with synthetic state values; they do not establish universal constant-time behavior. The bounded contracts establish the stated C-model properties only.

## Reproduction and design scope

[Harness](Harness/generator_qualification.c) · [Independent reference](References/reference.py) · [Timing harness](Harness/generator_timing.c) · [Timing runner](Runners/timing.py) · [Formal harness](Harness/generator_contract.c) · [Formal configuration](Configurations/formal.json)

The independent Python model uses SHAKE256 and the implementation's documented operation encoding. Reference equivalence is evidence of implementation behavior, not a security proof of the candidate construction. The extended review reconciles the selected candidate construction and records additional state/failure contracts and disposal-leaf machine-code inspection. Full acceptance awaits the remaining API, broader binary and inherited dependency obligations.

## Supplemental evidence

QSA-CSG-FAULT-001 and QSA-CSG-STATE-001 passed GCC and Clang release and sanitizer builds. [Results](../Entropy/Results/supplemental-results.json) · [Performance](../Entropy/Results/performance.json) · [Extended analytical review](../Entropy/Extended-Analysis/README.md).

## Final-gate evidence

Extended API and independent-context concurrency, bounded public-fixture corpus and instrumented fuzzing completed. BINSEC verified QSA-CSG-BINSEC-001 (generation) and QSA-CSG-BINSEC-002 (reseed) with qualified controls under the registered deterministic scalar model. [Final-gate register](../Entropy/Results/final-gate-progress.json). Transitive acceptance remains held.
