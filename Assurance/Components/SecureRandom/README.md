# SecureRandom | QSA-06B

The random-byte interface keeps a cache so that applications can make short requests. Crossing the cache boundary must deliver the next bytes in order.

The recorded sequence matched a single read when the requests crossed the 1,024-byte cache boundary. The stream comparison passed in 20 executions. The result concerns cache continuity and the measured synchronization scenarios. Seed acquisition has its own provider record.

[Methods, results and conclusion](../../../Assurance-Reports/Components/SecureRandom.md) · [Qualification decision](../../qualification-status.json#L557)

Source baseline: [4889ff080750cbbe490b18253040201a38863736](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Core execution: [run 49419778805](https://github.com/QRCS-CORP/QSC/actions/runs/49419778805), [tested workflow revision](https://github.com/QRCS-CORP/QSC/commit/d923cd0b3b4d5afebcb88b12ff06184f298f2c94). Timing and formal execution: [run 49420158696](https://github.com/QRCS-CORP/QSC/actions/runs/49420158696), [revision](https://github.com/QRCS-CORP/QSC/commit/64b01c72f11f9d311754eed93f84a853b6fcf51b). Selected formal retry: [run 49420478014](https://github.com/QRCS-CORP/QSC/actions/runs/49420478014).

Registered implementation qualification is complete. The shared results and applicability registers identify the evaluated contracts, configurations and upstream conditions.

[Shared execution and test records](../Entropy/Results/README.md) · [Applicability](../Entropy/Results/applicability.json) · [Claims](../Entropy/Results/claims.json) · [Dependency map](../Entropy/Results/dependency-map.json) · [Assurance catalogue](../../README.md)

## Qualification summary

Secure random services: Registered implementation qualification complete. Evaluated scope: SecureRandom, secrand.

## 1. Technology and implementation

SecureRandom offers synchronized random services over a CSG-backed cache. Cache consumption, range handling and disposal are key API contracts.

[SecureRandom source](https://github.com/QRCS-CORP/QSC/blob/4889ff080750cbbe490b18253040201a38863736/Source/QSC/secrand.c) · [API](https://github.com/QRCS-CORP/QSC/blob/4889ff080750cbbe490b18253040201a38863736/Source/QSC/secrand.h)

SecureRandom provides process-wide synchronized access to a CSG-backed 1,024-byte output cache, with serialized lifecycle transitions. Its range APIs map generated values to requested integer intervals. Seed provenance and the underlying CSG profile remain caller-dependent.

## 2. Test methodology and acceptance criteria

Fixture stream agreement, cache boundaries, bounded-range checks, synchronized generation and lifecycle testing, selected TSan and instrumentation.

The shared execution index distinguishes reference, instrumentation and verification evidence, unavailable providers and controls.

## 3. Execution environment

The shared matrix covers Linux GCC/Clang x86-64, Linux and macOS ARM64, and MSVC Windows x64. Native, sanitizer, timing and verification profiles are distinguished in the [execution register](../Entropy/Results/README.md).

## 4. Results by discipline

QSA-SECURERANDOM-FUNC-001 passed across 20 generator executions. The tested sequence spans the cache boundary, compares segmented and unsegmented consumption of the same public fixture stream, checks 1,024 bounded 32-bit integer results per execution and verifies post-disposal failure clearing. QSA-SECURERANDOM-TSAN-001 passed eight-worker synchronized generation, including the dedicated scalar ThreadSanitizer job.

Scalar GCC coverage: 92/229 lines, 42/130 branches and 9/31 functions. GCC analyzer: zero warnings. These results support the measured cache and concurrency scenarios; full range API coverage, lifecycle concurrency and allocation/entropy failure qualification remain open. Range membership checks alone do not establish distribution uniformity; the extended review additionally records the rejection-mapping argument conditional on uniform generator input.

[Shared generator harness](../CSG/Harness/generator_qualification.c) · [Results](../Entropy/Results/results.json)

### Supplemental evidence

QSA-SECURERANDOM-FUNC-002 passed GCC and Clang release and sanitizer builds, including selected integer interval boundaries. [Results](../Entropy/Results/supplemental-results.json) · [Performance](../Entropy/Results/performance.json) · [Extended analytical review](../Entropy/Extended-Analysis/README.md).

### Final-gate evidence

Extended integer API, synchronized lifecycle concurrency and public-fixture corpus/fuzzing passed in the registered configurations. [Final-gate register](../Entropy/Results/final-gate-progress.json). These results do not establish universal concurrent behavior under untested platform configurations or inherited foundation acceptance.

### Registered native test objectives

| Test identifier | Subject | Evaluated property |
| --- | --- | --- |
| QSA-SECURERANDOM-FUNC-001 | SecureRandom | Cache segmentation, range and disposal |
| QSA-SECURERANDOM-TSAN-001 | SecureRandom | Eight synchronized request workers |

The [shared execution register](../Entropy/Results/README.md) identifies the original and supplemental outcomes. The original common generator campaign recorded 288 passing group executions, 12 unavailable provider observations and zero failed groups; the counts are shared, not individual component totals.

## 5. Technical assessment

The registered cache, lifecycle and synchronized execution results support the measured random-service contracts. Transitive and broader configuration acceptance are governed by shared applicability and dependency registers.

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
