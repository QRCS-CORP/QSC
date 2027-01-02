# SecureRandom caching and concurrent requests

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/Entropy/Results/README.md) · [Results](../../Assurance/Components/Entropy/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**Splitting a request across the 1,024-byte cache boundary produced the same bytes as reading the test stream in one call.** Eight concurrent workers also completed the synchronized generation checks.

The random-byte interface keeps a cache so that applications can make short requests. Crossing the cache boundary must deliver the next bytes in order.

[Qualification decision](../../Assurance/qualification-status.json#L557) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

SecureRandom provides process-wide access to a cache filled by CSG. The service serializes lifecycle changes and supplies random bytes and integers in requested intervals. The caller’s initialization determines the seed source and CSG profile.

| QSA-06B | Evaluated configuration |
|---|---|
| Revisions | Production [4889ff08](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736) · Core workflow [d923cd0b](https://github.com/QRCS-CORP/QSC/commit/d923cd0b3b4d5afebcb88b12ff06184f298f2c94) · Timing and formal checks [64b01c72](https://github.com/QRCS-CORP/QSC/commit/64b01c72f11f9d311754eed93f84a853b6fcf51b) |
| Platforms and builds | The shared campaign covered Linux x86-64 with GCC and Clang, ARM64 on Linux and macOS, and Windows x64 with MSVC. A dedicated scalar ThreadSanitizer job observed synchronized requests. |

The provider and generator reports share a register. Use the operation and provider names to identify which observations apply here.

## 2. How the review evaluated the implementation

A fixed public stream made it possible to compare segmented and uninterrupted reads byte for byte. Separate checks examined integer bounds, output clearing on failure after disposal, synchronized requests and lifecycle changes under concurrency.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Stream consistency | [QSA-SECURERANDOM-FUNC-001](../../Assurance/Components/Entropy/Results/Tests/QSA-SECURERANDOM-FUNC-001.json) passed across 20 generator executions, including cache crossings and clearing after disposal. |
| Integer intervals | Each execution checked 1,024 bounded 32-bit values. [QSA-SECURERANDOM-FUNC-002](../../Assurance/Components/Entropy/Results/Tests/QSA-SECURERANDOM-FUNC-002.json) also passed selected interval boundaries in GCC and Clang release and sanitizer builds. |
| Synchronization | [QSA-SECURERANDOM-TSAN-001](../../Assurance/Components/Entropy/Results/Tests/QSA-SECURERANDOM-TSAN-001.json) passed the 8-worker generation scenario. Additional synchronized lifecycle checks passed in the registered configurations. |
| Measured coverage | The scalar GCC run exercised 92 of 229 lines, 42 of 130 branches and 9 of 31 functions. Later work separately covered additional integer operations and public test inputs. |

## 4. Final technical security assessment

These results support cache continuity and serialized access in the measured scenarios. Checking that values fall within an interval establishes range membership, while the review’s uniformity argument depends on uniform generator input.

The checks cover the recorded schedules and builds. Other concurrency patterns, allocation and entropy failures, and the actual CSG and provider configurations require separate evidence.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/SecureRandom/README.md) · [Technical analysis](../../Assurance/Components/Entropy/Extended-Analysis/README.md) · [Coverage](../../Assurance/Components/Entropy/Results/coverage.json) · [Performance](../../Assurance/Components/Entropy/Results/performance.json) · [Supplemental results](../../Assurance/Components/Entropy/Results/supplemental-results.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/Entropy/Results/README.md) · [Results](../../Assurance/Components/Entropy/Results/results.json) · [Artifact register](../../Assurance/Components/Entropy/Results/artifacts.json) |
| Recorded runs | [49419778805](https://github.com/QRCS-CORP/QSC/actions/runs/49419778805) · [49420158696](https://github.com/QRCS-CORP/QSC/actions/runs/49420158696) · [49420478014](https://github.com/QRCS-CORP/QSC/actions/runs/49420478014) |
| Which conclusions apply? | [Claims](../../Assurance/Components/Entropy/Results/claims.json) · [Method applicability](../../Assurance/Components/Entropy/Results/applicability.json) · [Dependencies](../../Assurance/Components/Entropy/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
