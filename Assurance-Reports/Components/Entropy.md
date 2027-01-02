# Entropy acquisition and platform random providers

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/Entropy/Results/README.md) · [Results](../../Assurance/Components/Entropy/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**The provider checks confirmed that supported requests respected the tested buffer limits and that the external callback interface rejected malformed responses.** Native processor randomness was available and passed acquisition checks in four core profiles.

The entropy interfaces request random bytes from the host or a registered provider. Callers need an explicit indication when a source cannot supply the requested data.

[Qualification decision](../../Assurance/qualification-status.json#L480) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

CSP reads the operating system random source. ACP requires that source and conditions it with Keccak, using system data and optional processor input as supplements. CJP collects timing jitter, RDP uses the RDRAND instruction when available, and ETR accepts a caller-supplied source. CJP and ETR use SHAKE512 conditioning.

| QSA-06A/B | Evaluated configuration |
|---|---|
| Revisions | Production [4889ff08](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736) · Core workflow [d923cd0b](https://github.com/QRCS-CORP/QSC/commit/d923cd0b3b4d5afebcb88b12ff06184f298f2c94) · Timing and formal checks [64b01c72](https://github.com/QRCS-CORP/QSC/commit/64b01c72f11f9d311754eed93f84a853b6fcf51b) |
| Platforms and builds | The shared campaign covered Linux x86-64 with GCC and Clang, ARM64 on Linux and macOS, and Windows x64 with MSVC. The native operating system calls included getrandom on Linux, BCryptGenRandom on Windows and arc4random_buf on macOS. |

The provider and generator reports share a register. Use the operation and provider names to identify which observations apply here.

## 2. How the review evaluated the implementation

The tests placed guard bytes around output buffers and distinguished unavailable hardware from unsuccessful acquisition. Controlled failure responses exercised operating system status handling, processor retries and external callbacks without depending on a real source failure.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Request sizes | [QSA-ENTROPY-FUNC-001](../../Assurance/Components/Entropy/Results/Tests/QSA-ENTROPY-FUNC-001.json) covered 9 CSP lengths and [QSA-ENTROPY-FUNC-002](../../Assurance/Components/Entropy/Results/Tests/QSA-ENTROPY-FUNC-002.json) covered 7 ACP lengths with output guards. |
| Processor and timer sources | [QSA-ENTROPY-FUNC-005](../../Assurance/Components/Entropy/Results/Tests/QSA-ENTROPY-FUNC-005.json) covered 8 partial-word sizes where RDRAND was available. All executed CJP acquisition checks passed. |
| External responses | [QSA-ENTROPY-FUNC-006](../../Assurance/Components/Entropy/Results/Tests/QSA-ENTROPY-FUNC-006.json) covered callback failures and short, zero and uniform responses. Supplemental checks confirmed repeated-block rejection. |
| System failures | The Linux CSP and ACP fault checks and Windows CSP failure-status checks passed. The macOS native function returns no status, so its checks covered request handling and output guards. |
| Concurrency | [QSA-ENTROPY-TSAN-001](../../Assurance/Components/Entropy/Results/Tests/QSA-ENTROPY-TSAN-001.json) completed concurrent requests from 8 ACP and CSP workers under GCC ThreadSanitizer. |

## 4. Final technical security assessment

The results support the registered acquisition, status and buffer handling contracts under the recorded host conditions. ACP still depends on successful operating system acquisition, and ETR depends on the device and callback selected by its caller.

Estimating physical source entropy under SP 800-90B requires raw measurements and a source-specific assessment. External devices, additional platform failures, wider lifecycle and concurrency cases and the deployed dependencies require separate review.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/Entropy/README.md) · [Technical analysis](../../Assurance/Components/Entropy/Extended-Analysis/README.md) · [Extended review](../../Assurance/Components/Entropy/Extended-Analysis/README.md) · [Coverage](../../Assurance/Components/Entropy/Results/coverage.json) · [Performance](../../Assurance/Components/Entropy/Results/performance.json) · [Supplemental results](../../Assurance/Components/Entropy/Results/supplemental-results.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/Entropy/Results/README.md) · [Results](../../Assurance/Components/Entropy/Results/results.json) · [Artifact register](../../Assurance/Components/Entropy/Results/artifacts.json) |
| Recorded runs | [49419778805](https://github.com/QRCS-CORP/QSC/actions/runs/49419778805) · [49420158696](https://github.com/QRCS-CORP/QSC/actions/runs/49420158696) · [49420478014](https://github.com/QRCS-CORP/QSC/actions/runs/49420478014) |
| Which conclusions apply? | [Claims](../../Assurance/Components/Entropy/Results/claims.json) · [Method applicability](../../Assurance/Components/Entropy/Results/applicability.json) · [Dependencies](../../Assurance/Components/Entropy/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
