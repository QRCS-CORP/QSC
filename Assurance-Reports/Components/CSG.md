# Cryptographic Sponge Generator

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/Entropy/Results/README.md) · [Results](../../Assurance/Components/Entropy/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**All 1,440 output comparisons matched an independent SHAKE256 model.** The generator also passed the tested seed rejection, request limit, automatic reseeding and disposal checks.

The Cryptographic Sponge Generator expands seed material into a byte stream. Repeating a controlled sequence lets the reviewer check both the returned bytes and how a request advances the state.

[Qualification decision](../../Assurance/qualification-status.json#L511) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

CSG implements the candidate XDRBG-256 profile with 64 bytes of evolving state. Strict initialization takes 48 to 64 seed bytes. The 32-byte legacy path is a separate compatibility option. One operation allows up to 344 output bytes and 84 bytes of additional input.

| QSA-06B | Evaluated configuration |
|---|---|
| Revisions | Production [4889ff08](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736) · Core workflow [d923cd0b](https://github.com/QRCS-CORP/QSC/commit/d923cd0b3b4d5afebcb88b12ff06184f298f2c94) · Timing and formal checks [64b01c72](https://github.com/QRCS-CORP/QSC/commit/64b01c72f11f9d311754eed93f84a853b6fcf51b) |
| Platforms and builds | The shared campaign covered Linux x86-64 with GCC and Clang, ARM64 on Linux and macOS, and Windows x64 with MSVC. The timing measurements used fixed-length generation with synthetic state values on scalar GCC and Clang builds. |

The provider and generator reports share a register. Use the operation and provider names to identify which observations apply here.

## 2. How the review evaluated the implementation

A Python reference encoded each operation separately and generated deterministic output sequences for comparison. Separate cases exercised automatic initialization through ACP, prediction resistance, invalid inputs, state clearing and independent concurrent instances.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Deterministic output | [QSA-CSG-FUNC-001](../../Assurance/Components/Entropy/Results/Tests/QSA-CSG-FUNC-001.json) compared 36 sequences in each of 20 executions. All 720 sequences matched across 1,440 output comparisons. |
| Limits and lifecycle | [QSA-CSG-FUNC-002](../../Assurance/Components/Entropy/Results/Tests/QSA-CSG-FUNC-002.json) passed strict and compatibility initialization, maximum request, chunking and disposal checks. [QSA-CSG-FUNC-003](../../Assurance/Components/Entropy/Results/Tests/QSA-CSG-FUNC-003.json) passed the automatic initialization and prediction resistance cases. |
| Timing measurements | The two scalar builds each supplied 1,049,769 observations. Maximum absolute t-statistics were 1.145 for GCC and 2.060 for Clang. |
| State and binary checks | CBMC verified selected rejection, counter and clearing properties within its bounds. BINSEC verified the selected scalar generation and reseed targets in the deterministic model. |

## 4. Final technical security assessment

The evidence supports implementation agreement with the candidate profile for the tested operations. The strength of automatically reseeded output still depends on the entropy supplied by ACP and the underlying SHAKE256 implementation.

Keep each instance under one caller’s control and exclude concurrent use of the same state. Reference agreement leaves the candidate construction’s security, broader API and binary behaviour and acceptance of deployed dependencies as separate questions.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/CSG/README.md) · [Technical analysis](../../Assurance/Components/Entropy/Extended-Analysis/README.md) · [Coverage](../../Assurance/Components/Entropy/Results/coverage.json) · [Performance](../../Assurance/Components/Entropy/Results/performance.json) · [Supplemental results](../../Assurance/Components/Entropy/Results/supplemental-results.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/Entropy/Results/README.md) · [Results](../../Assurance/Components/Entropy/Results/results.json) · [Artifact register](../../Assurance/Components/Entropy/Results/artifacts.json) |
| Recorded runs | [49419778805](https://github.com/QRCS-CORP/QSC/actions/runs/49419778805) · [49420158696](https://github.com/QRCS-CORP/QSC/actions/runs/49420158696) · [49420478014](https://github.com/QRCS-CORP/QSC/actions/runs/49420478014) |
| Which conclusions apply? | [Claims](../../Assurance/Components/Entropy/Results/claims.json) · [Method applicability](../../Assurance/Components/Entropy/Results/applicability.json) · [Dependencies](../../Assurance/Components/Entropy/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
