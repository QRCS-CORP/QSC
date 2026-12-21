# QSC entropy collection and platform sources | QSA-06A

Source baseline: [4889ff080750cbbe490b18253040201a38863736](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Core execution: [run 49419778805](https://github.com/QRCS-CORP/QSC/actions/runs/49419778805), [tested workflow revision](https://github.com/QRCS-CORP/QSC/commit/d923cd0b3b4d5afebcb88b12ff06184f298f2c94). Timing and formal execution: [run 49420158696](https://github.com/QRCS-CORP/QSC/actions/runs/49420158696), [revision](https://github.com/QRCS-CORP/QSC/commit/64b01c72f11f9d311754eed93f84a853b6fcf51b). Selected formal retry: [run 49420478014](https://github.com/QRCS-CORP/QSC/actions/runs/49420478014).

The scoped implementation executions are complete. Full assurance acceptance remains held pending the residual verification and dependency reconciliation recorded in the shared registers.

[Assurance catalogue](../../README.md) · [Results and methods](Results/README.md) · [CSG](../CSG/README.md) · [HCG](../HCG/README.md) · [SecureRandom](../SecureRandom/README.md)

## Qualification summary

Entropy collection and platform random providers: Scoped implementation qualification complete; transitive acceptance held. Evaluated scope: ACP, CJP, RDP, CSP, ETR.

## 1. Technology and implementation

Entropy collection obtains randomness from operating-system and platform providers; availability and provider status are part of the evaluated contract.

| Provider | Implemented acquisition and conditioning | Executed evidence |
|---|---|---|
| [ACP](https://github.com/QRCS-CORP/QSC/blob/4889ff080750cbbe490b18253040201a38863736/Source/QSC/acp.c) | Mandatory operating-system CSPRNG; supplemental system statistics and optional RDRAND; Keccak conditioning | Guarded requests at seven lengths, concurrent CSP/ACP requests |
| [CSP](https://github.com/QRCS-CORP/QSC/blob/4889ff080750cbbe490b18253040201a38863736/Source/QSC/csp.c) | BCryptGenRandom on Windows, getrandom on Linux, arc4random_buf on macOS/BSD, /dev/urandom fallback elsewhere | Guarded requests at nine lengths; concurrency |
| [CJP](https://github.com/QRCS-CORP/QSC/blob/4889ff080750cbbe490b18253040201a38863736/Source/QSC/cjp.c) | Local timing jitter collection with timer suitability and health checks; auxiliary inputs and SHAKE512 conditioning | Native availability and guarded acquisition |
| [RDP](https://github.com/QRCS-CORP/QSC/blob/4889ff080750cbbe490b18253040201a38863736/Source/QSC/rdp.c) | Compile-time and runtime RDRAND eligibility, bounded retries, partial-word output | Eight partial-word lengths; unavailable paths distinguished from acquisition |
| [ETR](https://github.com/QRCS-CORP/QSC/blob/4889ff080750cbbe490b18253040201a38863736/Source/QSC/etr.c) | Caller-owned external-source callback, exact returned-length and basic source-response checks; SHAKE512 conditioning | Synthetic registration, duplicate registration rejection, disposal, failed/short/zero/uniform responses |

ACP requires CSP success; statistics are supplemental, not independent sufficient entropy. Native OS and processor facilities remain within the environmental trust model. CJP suitability is host dependent. ETR uses an explicitly registered external callback; concurrent callback use requires a thread-safe callback and context, with lifecycle transitions excluded.

## 2. Test methodology and acceptance criteria

Provider and synthetic fixture checks, availability/status behavior, conditioned output and instrumented execution, with platform trust boundaries separately recorded.

The shared execution index distinguishes reference, instrumentation and verification evidence, unavailable providers and controls.

## 3. Execution environment

The shared matrix covers Linux GCC/Clang x86-64, Linux and macOS ARM64, and MSVC Windows x64. Native, sanitizer, timing and verification profiles are distinguished in the [execution register](Results/README.md).

## 4. Results by discipline

The nine core compiler/platform profiles and two additional scalar profiles completed after a targeted AVX-512 host retry. Native RDP acquisition passed in four core profiles; unsupported RDP paths were checked separately. All executed CJP acquisition tests passed. The eight-worker ACP/CSP request group completed under GCC ThreadSanitizer. Static analysis reported zero warnings across the eight owned randomness modules. See [coverage](Results/coverage.json) for measured line, branch and function counts, not platform-wide claims.

No numerical min-entropy estimate is assigned to native or synthetic outputs. SP 800-90B requires appropriately acquired raw-source data and an applicable assessment methodology; conditioned generator output and mock callbacks do not establish physical entropy.

### Supplemental evidence

[Contract and performance results](Results/supplemental-results.json) · [Performance](Results/performance.json) · [Extended analytical review](Extended-Analysis/README.md). Synthetic provider responses do not establish native entropy quality.

### Final-gate evidence

The isolated Windows CSP request/failure-status and macOS request/guard contracts completed successfully in release and instrumented builds. macOS exposes a void-returning native API, so the status-failure case is not applicable to that backend. [Final-gate register](Results/final-gate-progress.json). The upstream foundation workflow results do not establish full inherited acceptance; physical external-source qualification remains conditional.

### Registered native test objectives

| Test identifier | Subject | Evaluated property |
| --- | --- | --- |
| QSA-ENTROPY-FUNC-001 | CSP | Native request sizes and output guards |
| QSA-ENTROPY-FUNC-002 | ACP | Native request sizes and output guards |
| QSA-ENTROPY-FUNC-003 | ETR | Registration, guarded generation and disposal |
| QSA-ENTROPY-FUNC-004 | CJP | Native timer availability, acquisition and guards |
| QSA-ENTROPY-FUNC-005 | RDP | Runtime/compile-time availability and partial-word requests |
| QSA-ENTROPY-FUNC-006 | ETR | External callback negative response fixtures |
| QSA-ENTROPY-TSAN-001 | ACP/CSP | Eight concurrent native request workers |

The [shared execution register](../Entropy/Results/README.md) identifies the original and supplemental outcomes. The original common generator campaign recorded 288 passing group executions, 12 unavailable provider observations and zero failed groups; the counts are shared, not individual component totals.

## 5. Technical assessment

Use [provider harness](Harness/provider_qualification.c) and [qualification runner](Runners/qualify.py), with the immutable workflow revision linked above. The primary archives contain commands, version logs, binary checksums, actual result records and retained disassembly. Supplemental Linux CSP and ACP fault contracts, synthetic RDP retry contracts, ETR repeated-block rejection, and host performance have now passed. Remaining acceptance requires applicable platform-specific fault seams, extended lifecycle/concurrency and API coverage, broader binary verification and dependency closure. The physical external device case remains conditional.

[Machine-readable results](Results/results.json) · [Artifact register](Results/artifacts.json) · [Claims](Results/claims.json) · [Applicability](Results/applicability.json)

## 6. Evidence and reproduction

| Resource | Content |
| --- | --- |
| [Execution evidence](Results/README.md) | Stable test records and runner provenance |
| [Structured results](Results/results.json) | Machine-readable outcomes |
| [Claims](Results/claims.json) | Evidence-backed claims |
| [Coverage](Results/coverage.json) | Measured coverage scope |
| [Applicability](Results/applicability.json) | Qualified scope and conditions |
| [Primary evidence](Results/artifacts.json) | Original artifacts and provenance |
| [Dependencies](Results/dependency-map.json) | Dependency conditions and identity |
| [Component manifest](SHA256SUMS) | Component integrity |
| [Global manifest](../../SHA256SUMS) | Assurance integrity |
