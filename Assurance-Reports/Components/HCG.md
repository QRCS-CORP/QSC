# HMAC Cryptographic Generator

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/Entropy/Results/README.md) · [Results](../../Assurance/Components/Entropy/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**All 720 output comparisons matched the independent HMAC-DRBG reference.** The implementation also passed the tested input limits, oversized request rejection, automatic initialization and disposal checks.

The HMAC-based generator maintains state between requests. The tests used controlled inputs so that an independent implementation could calculate the expected output at each step.

[Qualification decision](../../Assurance/qualification-status.json#L534) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

HCG uses HMAC-SHA512 with the SP 800-90A Revision 1 mechanism. The 256-bit profile requires at least 32 entropy bytes and a separate nonce of at least 16 bytes, or at least 48 combined bytes without a separate nonce. The local input and request limits are each 65,536 bytes.

| QSA-06B | Evaluated configuration |
|---|---|
| Revisions | Production [4889ff08](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736) · Core workflow [d923cd0b](https://github.com/QRCS-CORP/QSC/commit/d923cd0b3b4d5afebcb88b12ff06184f298f2c94) · Timing and formal checks [64b01c72](https://github.com/QRCS-CORP/QSC/commit/64b01c72f11f9d311754eed93f84a853b6fcf51b) |
| Platforms and builds | The shared campaign covered Linux x86-64 with GCC and Clang, ARM64 on Linux and macOS, and Windows x64 with MSVC. Scalar GCC and Clang builds supplied the timing observations. |

The provider and generator reports share a register. Use the operation and provider names to identify which observations apply here.

## 2. How the review evaluated the implementation

Independent fixtures applied the HMAC-DRBG update and generation equations with separate entropy, nonce, personalization, reseed and additional inputs. The reviewers checked automatic initialization and prediction resistance through ACP separately from deterministic output agreement.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Reference sequences | [QSA-HCG-FUNC-001](../../Assurance/Components/Entropy/Results/Tests/QSA-HCG-FUNC-001.json) compared 18 sequences in each of 20 executions. All 360 sequences matched across 720 output comparisons. |
| Request boundaries | [QSA-HCG-FUNC-002](../../Assurance/Components/Entropy/Results/Tests/QSA-HCG-FUNC-002.json) passed minimum input, guarded maximum output, oversized request rejection and disposal checks. |
| Automatic operation | [QSA-HCG-FUNC-003](../../Assurance/Components/Entropy/Results/Tests/QSA-HCG-FUNC-003.json) passed the automatic initialization and prediction resistance cases. Supplemental fault and state checks passed in release and sanitizer builds. |
| Timing measurements | Each scalar build supplied 1,049,769 observations. Maximum absolute t-statistics were 1.473 for GCC and 3.005 for Clang. |
| State transitions | CBMC verified selected rejection, clearing and counter properties within its bounds. BINSEC verified the selected deterministic scalar generation and update targets. |

## 4. Final technical security assessment

The evidence supports the tested HMAC-DRBG state transitions and enforcement of the implementation’s input conditions. Meeting the byte minimum alone cannot establish the entropy content of the seed or a security rating for a deployment.

Callers must synchronize access to shared state. The independent fixtures carry no official validation status. Applying historical validation vectors requires matching the source and configuration, and broader API, binary and dependency review remains open.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/HCG/README.md) · [Technical analysis](../../Assurance/Components/Entropy/Extended-Analysis/README.md) · [Coverage](../../Assurance/Components/Entropy/Results/coverage.json) · [Performance](../../Assurance/Components/Entropy/Results/performance.json) · [Supplemental results](../../Assurance/Components/Entropy/Results/supplemental-results.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/Entropy/Results/README.md) · [Results](../../Assurance/Components/Entropy/Results/results.json) · [Artifact register](../../Assurance/Components/Entropy/Results/artifacts.json) |
| Recorded runs | [49419778805](https://github.com/QRCS-CORP/QSC/actions/runs/49419778805) · [49420158696](https://github.com/QRCS-CORP/QSC/actions/runs/49420158696) · [49420478014](https://github.com/QRCS-CORP/QSC/actions/runs/49420478014) |
| Which conclusions apply? | [Claims](../../Assurance/Components/Entropy/Results/claims.json) · [Method applicability](../../Assurance/Components/Entropy/Results/applicability.json) · [Dependencies](../../Assurance/Components/Entropy/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
