# SecureRandom | QSA-06B

Source baseline: [4889ff080750cbbe490b18253040201a38863736](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Core execution: [run 49419778805](https://github.com/QRCS-CORP/QSC/actions/runs/49419778805), [tested workflow revision](https://github.com/QRCS-CORP/QSC/commit/d923cd0b3b4d5afebcb88b12ff06184f298f2c94). Timing and formal execution: [run 49420158696](https://github.com/QRCS-CORP/QSC/actions/runs/49420158696), [revision](https://github.com/QRCS-CORP/QSC/commit/64b01c72f11f9d311754eed93f84a853b6fcf51b). Selected formal retry: [run 49420478014](https://github.com/QRCS-CORP/QSC/actions/runs/49420478014).

The scoped implementation executions are complete. Full assurance acceptance remains held pending the residual verification and dependency reconciliation recorded in the shared registers.

[Shared execution and test records](../Entropy/Results/README.md) · [Applicability](../Entropy/Results/applicability.json) · [Claims](../Entropy/Results/claims.json) · [Dependency map](../Entropy/Results/dependency-map.json) · [Assurance catalogue](../../README.md)

## Architecture

[SecureRandom source](https://github.com/QRCS-CORP/QSC/blob/4889ff080750cbbe490b18253040201a38863736/Source/QSC/secrand.c) · [API](https://github.com/QRCS-CORP/QSC/blob/4889ff080750cbbe490b18253040201a38863736/Source/QSC/secrand.h)

SecureRandom provides process-wide synchronized access to a CSG-backed 1,024-byte output cache, with serialized lifecycle transitions. Its range APIs map generated values to requested integer intervals. Seed provenance and the underlying CSG profile remain caller-dependent.

## Scoped evidence

QSA-SECURERANDOM-FUNC-001 passed across 20 generator executions. The tested sequence spans the cache boundary, compares segmented and unsegmented consumption of the same public fixture stream, checks 1,024 bounded 32-bit integer results per execution and verifies post-disposal failure clearing. QSA-SECURERANDOM-TSAN-001 passed eight-worker synchronized generation, including the dedicated scalar ThreadSanitizer job.

Scalar GCC coverage: 92/229 lines, 42/130 branches and 9/31 functions. GCC analyzer: zero warnings. These results support the measured cache and concurrency scenarios; full range API coverage, lifecycle concurrency and allocation/entropy failure qualification remain open. Range membership checks alone do not establish distribution uniformity; the extended review additionally records the rejection-mapping argument conditional on uniform generator input.

[Shared generator harness](../CSG/Harness/generator_qualification.c) · [Results](../Entropy/Results/results.json)

## Supplemental evidence

QSA-SECURERANDOM-FUNC-002 passed GCC and Clang release and sanitizer builds, including selected integer interval boundaries. [Results](../Entropy/Results/supplemental-results.json) · [Performance](../Entropy/Results/performance.json) · [Extended analytical review](../Entropy/Extended-Analysis/README.md).

## Final-gate evidence

Extended integer API, synchronized lifecycle concurrency and public-fixture corpus/fuzzing passed in the registered configurations. [Final-gate register](../Entropy/Results/final-gate-progress.json). These results do not establish universal concurrent behavior under untested platform configurations or inherited foundation acceptance.
