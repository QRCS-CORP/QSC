# SHA-2 message digests

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/SHA2/Results/README.md) · [Results](../../Assurance/Components/SHA2/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**SHA-256, SHA-384 and SHA-512 matched independent reference digests at 28 message lengths.** Processing the message in chunks produced the same digest as processing it in one call.

SHA-2 computes a fixed-length digest. The tests examined lengths at which padding or an extra input block changes the work needed to finish the message.

[Qualification decision](../../Assurance/qualification-status.json#L353) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

The tested interfaces compute fixed digests of 32, 48 and 64 bytes respectively. The checks covered single-call hashing, incremental updates, finalization, disposal of the hash state and selected internal compression operations.

| QSA-02 | Evaluated configuration |
|---|---|
| Revisions | Production [8d2ed568](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46) · Qualification [2c9b2675](https://github.com/QRCS-CORP/QSC/commit/2c9b2675cf4bda95942c7d296d8a065b7629ae8c) |
| Platforms and builds | The 17 shared QSA-02 profiles covered scalar and accelerated GCC and Clang builds on x86-64 and ARM64, plus scalar MSVC on Windows. The accelerated configurations included Intel SHA instructions, AVX2, AVX-512 and ARM SHA extensions. The binary verification targets used GCC scalar code. |

SHA-2, HMAC, HKDF and PBMAC1 share a campaign. Count the 39 jobs once across the four reports.

## 2. How the review evaluated the implementation

Independent Python calculations supplied expected results for empty messages and lengths around padding and block boundaries. Published compression examples for the message abc checked the underlying block computation separately. Repeating the incremental checks across builds tested whether different implementations produced consistent results.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Digest agreement | [QSA-SHA2-FUNC-256](../../Assurance/Components/SHA2/Results/Tests/QSA-SHA2-FUNC-256.json), [QSA-SHA2-FUNC-384](../../Assurance/Components/SHA2/Results/Tests/QSA-SHA2-FUNC-384.json) and [QSA-SHA2-FUNC-512](../../Assurance/Components/SHA2/Results/Tests/QSA-SHA2-FUNC-512.json) each recorded 42 observations across configurations. All three variants matched the independent results and the published compression examples. |
| State handling | All 17 profiles exercised agreement between incremental and single-call hashing and checked disposal of the hash state. |
| Compiled compression | [QSA-SHA2-BINSEC-256](../../Assurance/Components/SHA2/Results/Tests/QSA-SHA2-BINSEC-256.json) and [QSA-SHA2-BINSEC-512](../../Assurance/Components/SHA2/Results/Tests/QSA-SHA2-BINSEC-512.json) verified the selected scalar compression paths under the recorded execution models. |
| Source coverage | All compiled functions ran in each of eight instrumented GCC profiles. The scalar build exercised 1,326 of 1,342 executable lines and 229 of 302 branch outcomes in the shared SHA-2 module. |

## 4. Final technical security assessment

The reference and streaming comparisons support correct digest processing at the tested lengths, including the points where padding changes the number of blocks. Collision and preimage resistance remain properties of the underlying hash algorithms outside these implementation checks.

The SHA-384 and SHA-512 length carry at 2^61 bytes and defensive finalization paths still need targeted review. Broader acceptance also requires review of accelerated code across function calls, remaining lifecycle and platform checks and confirmation of QSA-13A utility coverage.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/SHA2/README.md) · [Technical analysis](../../Assurance/Components/SHA2/Analysis/README.md) · [Coverage](../../Assurance/Components/SHA2/Results/coverage.json) · [Timing](../../Assurance/Components/SHA2/Results/timing.json) · [Formal checks](../../Assurance/Components/SHA2/Results/formal.json) · [Performance](../../Assurance/Components/SHA2/Results/performance.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/SHA2/Results/README.md) · [Results](../../Assurance/Components/SHA2/Results/results.json) · [Artifact register](../../Assurance/Components/SHA2/Results/artifacts.json) · [Retention inventory](../../Assurance/Components/SHA2/Results/retention-inventory.json) |
| Recorded runs | [49221157140](https://github.com/QRCS-CORP/QSC/actions/runs/49221157140) |
| Which conclusions apply? | [Claims](../../Assurance/Components/SHA2/Results/claims.json) · [Method applicability](../../Assurance/Components/SHA2/Results/applicability.json) · [Dependencies](../../Assurance/Components/SHA2/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
