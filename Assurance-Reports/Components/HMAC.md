# HMAC authentication with SHA-2

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/SHA2/Results/README.md) · [Results](../../Assurance/Components/SHA2/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**All three HMAC variants produced the expected authentication tags across eight key lengths and 28 message lengths.** The campaign also checked that finalization and explicit disposal cleared the tested state.

HMAC uses a secret key and a hash function to produce a message authentication tag. Key length matters because the interface processes long keys differently.

[Qualification decision](../../Assurance/qualification-status.json#L384) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

HMAC-SHA-256, HMAC-SHA-384 and HMAC-SHA-512 authenticate messages with a shared secret. The campaign covered incremental message processing, tag generation, finalization and disposal of the keyed state.

| QSA-02 | Evaluated configuration |
|---|---|
| Revisions | Production [8d2ed568](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46) · Qualification [2c9b2675](https://github.com/QRCS-CORP/QSC/commit/2c9b2675cf4bda95942c7d296d8a065b7629ae8c) |
| Platforms and builds | The 17 shared QSA-02 profiles covered scalar and accelerated GCC and Clang builds on x86-64 and ARM64, plus scalar MSVC on Windows. The timing and compiled-code checks covered selected scalar operations. |

SHA-2, HMAC, HKDF and PBMAC1 share a campaign. Count the 39 jobs once across the four reports.

## 2. How the review evaluated the implementation

RFC 4231 case 1 supplied a published expected tag for each variant. Independent calculations varied the key and message lengths to check how the keyed hash handles different input sizes. Bounded checks examined the contents of the context after disposal.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Tag comparison | Each variant matched RFC 4231 case 1 and the independent references. [QSA-HMAC-FUNC-256](../../Assurance/Components/SHA2/Results/Tests/QSA-HMAC-FUNC-256.json), [QSA-HMAC-FUNC-384](../../Assurance/Components/SHA2/Results/Tests/QSA-HMAC-FUNC-384.json) and [QSA-HMAC-FUNC-512](../../Assurance/Components/SHA2/Results/Tests/QSA-HMAC-FUNC-512.json) each recorded 42 observations across configurations. |
| Context disposal | CBMC verified one bounded disposal target per variant. The functional checks also exercised erasure on finalization. |
| Keyed timing | Six scalar timing executions detected no difference at the stated threshold under the measured conditions. |
| Compiled operation | [QSA-HMAC-BINSEC-256](../../Assurance/Components/SHA2/Results/Tests/QSA-HMAC-BINSEC-256.json) verified the selected scalar HMAC-SHA-256 target under its relational execution model. |

## 4. Final technical security assessment

The comparisons support correct tag generation for the evaluated key and message lengths, and the disposal checks support erasure of the modelled contexts. Authentication in a deployment also depends on secret key quality and the application’s tag policy.

The compiled verification result applies only to the selected SHA-256 target. Broader acceptance requires review of accelerated implementations and their callers, remaining lifecycle and platform cases, and matching SHA-2 and memory utility evidence.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/HMAC/README.md) · [Technical analysis](../../Assurance/Components/SHA2/Analysis/README.md) · [Coverage](../../Assurance/Components/SHA2/Results/coverage.json) · [Timing](../../Assurance/Components/SHA2/Results/timing.json) · [Formal checks](../../Assurance/Components/SHA2/Results/formal.json) · [Performance](../../Assurance/Components/SHA2/Results/performance.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/SHA2/Results/README.md) · [Results](../../Assurance/Components/SHA2/Results/results.json) · [Artifact register](../../Assurance/Components/SHA2/Results/artifacts.json) · [Retention inventory](../../Assurance/Components/SHA2/Results/retention-inventory.json) |
| Recorded runs | [49221157140](https://github.com/QRCS-CORP/QSC/actions/runs/49221157140) |
| Which conclusions apply? | [Claims](../../Assurance/Components/SHA2/Results/claims.json) · [Method applicability](../../Assurance/Components/SHA2/Results/applicability.json) · [Dependencies](../../Assurance/Components/SHA2/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
