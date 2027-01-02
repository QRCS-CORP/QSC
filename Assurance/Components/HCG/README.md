# HMAC Cryptographic Generator (HCG) | QSA-06B

The HMAC-based generator maintains state between requests. The tests used controlled inputs so that an independent implementation could calculate the expected output at each step.

All 720 output comparisons matched the independent reference. The selected request limits and state transitions behaved as recorded. This result belongs to the shared generator campaign. A controlled sequence cannot assess the entropy supplied by a deployment.

[Methods, results and conclusion](../../../Assurance-Reports/Components/HCG.md) · [Qualification decision](../../qualification-status.json#L534)

Source baseline: [4889ff080750cbbe490b18253040201a38863736](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Core execution: [run 49419778805](https://github.com/QRCS-CORP/QSC/actions/runs/49419778805), [tested workflow revision](https://github.com/QRCS-CORP/QSC/commit/d923cd0b3b4d5afebcb88b12ff06184f298f2c94). Timing and formal execution: [run 49420158696](https://github.com/QRCS-CORP/QSC/actions/runs/49420158696), [revision](https://github.com/QRCS-CORP/QSC/commit/64b01c72f11f9d311754eed93f84a853b6fcf51b). Selected formal retry: [run 49420478014](https://github.com/QRCS-CORP/QSC/actions/runs/49420478014).

Registered implementation qualification is complete. The shared results and applicability registers identify the evaluated contracts, configurations and upstream conditions.

[Shared execution and test records](../Entropy/Results/README.md) · [Applicability](../Entropy/Results/applicability.json) · [Claims](../Entropy/Results/claims.json) · [Dependency map](../Entropy/Results/dependency-map.json) · [Assurance catalogue](../../README.md)

## Qualification summary

HMAC Cryptographic Generator: Registered implementation qualification complete. Evaluated scope: HCG, HMAC-DRBG SHA-512.

## 1. Technology and implementation

HCG is a stateful HMAC-SHA-512 generator. Reference correspondence, state transitions and automatically seeded operation are separate properties.

[HCG source](https://github.com/QRCS-CORP/QSC/blob/4889ff080750cbbe490b18253040201a38863736/Source/QSC/hcg.c) · [API and parameters](https://github.com/QRCS-CORP/QSC/blob/4889ff080750cbbe490b18253040201a38863736/Source/QSC/hcg.h) · [NIST SP 800-90A Rev. 1](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final)

HCG implements HMAC-DRBG using HMAC-SHA512. The deterministic interface distinguishes entropy, nonce, personalization, reseed and Generate additional input. Automatic initialization and prediction resistance acquire entropy through ACP. The 256-bit strength profile requires at least 32 entropy bytes with a separate nonce of at least 16 bytes, or at least 48 combined bytes without a separate nonce. Request and local input bounds are 65,536 bytes. Caller-owned state must not be shared without external synchronization.

## 2. Test methodology and acceptance criteria

Independent HMAC-DRBG references, generation and reseeding lifecycle, disposal, selected timing and verification, supplemental lifecycle checks.

The shared execution index distinguishes reference, instrumentation and verification evidence, unavailable providers and controls.

## 3. Execution environment

The shared matrix covers Linux GCC/Clang x86-64, Linux and macOS ARM64, and MSVC Windows x64. Native, sanitizer, timing and verification profiles are distinguished in the [execution register](../Entropy/Results/README.md).

## 4. Results by discipline

| Test | Result |
|---|---|
| QSA-HCG-FUNC-001 | 18 independent reference sequences per execution, 360 sequences across 20 generator executions; 720 output comparisons matched |
| QSA-HCG-FUNC-002 | Minimum input, guarded maximum request, oversized request rejection and disposal passed |
| QSA-HCG-FUNC-003 | Automatic initialization and prediction-resistance lifecycle passed |
| QSA-HCG-CT-001 | GCC and Clang scalar screens: 1,049,769 observations each; max absolute t 1.473 and 3.005; controls qualified |
| QSA-HCG-CBMC-001 | Selected bounded rejection, output clearing and counter contracts verified |
| QSA-HCG-CBMC-002 | Selected bounded entire-state disposal contract verified |

Scalar GCC coverage: 132/151 lines, 77/140 branches, 11/13 functions. GCC analyzer: zero warnings. Release disassembly is retained for nine core profiles. The independently computed public fixtures implement the HMAC-DRBG update and generate equations; these are not official ACVP vectors. Historical ACVTS Demo results may be inherited only after exact source/configuration reconciliation.

### Supplemental evidence

QSA-HCG-FAULT-001 and QSA-HCG-STATE-001 passed GCC and Clang release and sanitizer builds. [Results](../Entropy/Results/supplemental-results.json) · [Performance](../Entropy/Results/performance.json) · [Extended analytical review](../Entropy/Extended-Analysis/README.md).

### Final-gate evidence

Extended API and independent-context concurrency, bounded public-fixture corpus and instrumented fuzzing completed. BINSEC verified QSA-HCG-BINSEC-001 (generation) and QSA-HCG-BINSEC-002 (update) with qualified controls under the registered deterministic scalar model. [Final-gate register](../Entropy/Results/final-gate-progress.json). Historical vector applicability and transitive acceptance remain separate.

### Registered native test objectives

| Test identifier | Subject | Evaluated property |
| --- | --- | --- |
| QSA-HCG-FUNC-001 | HCG | 18 independent HMAC-SHA512 reference sequences |
| QSA-HCG-FUNC-002 | HCG | Minimum entropy input length, maximum request and disposal |
| QSA-HCG-FUNC-003 | HCG | Automatic initialization and prediction-resistance lifecycle |

The [shared execution register](../Entropy/Results/README.md) identifies the original and supplemental outcomes. The original common generator campaign recorded 288 passing group executions, 12 unavailable provider observations and zero failed groups; the counts are shared, not individual component totals.

## 5. Technical assessment

[Shared generator harness](../CSG/Harness/generator_qualification.c) · [Reference model](../CSG/References/reference.py) · [Timing runner](../CSG/Runners/timing.py) · [Formal configuration](../CSG/Configurations/formal.json)

The mechanism and its entropy input assumptions are distinct. No entropy certification or blanket timing guarantee is inferred. The extended review reconciles selected SP 800-90A construction requirements, additional state/failure contracts and disposal-leaf machine-code inspection. Full acceptance awaits broader API/binary verification, reconciliation of historical vector evidence and inherited dependency obligations.

## 6. Evidence and reproduction

| Resource | Content |
| --- | --- |
| [Execution evidence](../Entropy/Results/README.md) | Stable test records and runner provenance |
| [Structured results](../Entropy/Results/results.json) | Machine-readable outcomes |
| [Claims](../Entropy/Results/claims.json) | Evidence-backed claims |
| [Coverage](../Entropy/Results/coverage.json) | Measured coverage scope |
| [Applicability](../Entropy/Results/applicability.json) | Qualified scope and conditions |
| [Primary evidence](../Entropy/Results/artifacts.json) | Original artifacts and provenance |
| [Dependencies](../Entropy/Results/dependency-map.json) | Dependency conditions and identity |
| [Component manifest](SHA256SUMS) | Component integrity |
| [Global manifest](../../SHA256SUMS) | Assurance integrity |
