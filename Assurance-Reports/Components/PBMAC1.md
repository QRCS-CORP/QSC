# PBMAC1 password-based message authentication

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/SHA2/Results/README.md) · [Results](../../Assurance/Components/SHA2/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**All three PBMAC1 variants agreed with independent calculations for key derivation and tag generation.** The tested verification interfaces rejected incorrect tags and incorrect tag lengths.

PBMAC1 derives a key from a password and uses that key to authenticate a message. The derivation settings must agree before a recipient can verify the tag.

[Qualification decision](../../Assurance/qualification-status.json#L448) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

The API derives a key of up to 64 bytes with PBKDF2-HMAC and then authenticates the message with HMAC. The campaign covered SHA-256, SHA-384 and SHA-512, streaming updates, verification, iteration limits and allowed key lengths.

| QSA-02 | Evaluated configuration |
|---|---|
| Revisions | Production [8d2ed568](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46) · Qualification [2c9b2675](https://github.com/QRCS-CORP/QSC/commit/2c9b2675cf4bda95942c7d296d8a065b7629ae8c) |
| Platforms and builds | The 17 shared QSA-02 profiles covered scalar and accelerated GCC and Clang builds on x86-64 and ARM64, plus scalar MSVC on Windows. Scalar timing observations covered PBMAC1-SHA-256 and PBMAC1-SHA-512. |

SHA-2, HMAC, HKDF and PBMAC1 share a campaign. Count the 39 jobs once across the four reports.

## 2. How the review evaluated the implementation

Separate PBKDF2 and HMAC references checked the derived key and message tag independently. The harness also supplied incorrect tags, invalid lengths and calls in invalid states to check that verification and parameter handling enforced the API contract.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Derivation and authentication | Each of the three variants matched independent results for 18 parameter sets. The corresponding functional records contain 42 observations per variant across configurations. |
| Rejection behaviour | The campaign exercised iteration and key length limits and invalid operation states. [QSA-PBMAC1-CBMC-001](../../Assurance/Components/SHA2/Results/Tests/QSA-PBMAC1-CBMC-001.json) verified the selected bounded rejection rules. |
| Input variation | [QSA-SHA2-FUZZ-001](../../Assurance/Components/SHA2/Results/Tests/QSA-SHA2-FUZZ-001.json) completed 100,000 bounded fuzzing calls. Four scalar timing runs covered the SHA-256 and SHA-512 variants. |
| Source coverage | Each of eight GCC profiles exercised all 14 PBMAC1 functions, 189 of 190 executable lines and 70 of 92 branch outcomes. |

## 4. Final technical security assessment

The independent comparisons support correct composition of password-based derivation and message authentication in the evaluated API. Resistance to password guessing depends on password quality and the chosen iteration count.

Cleanup after a rejected update following successful initialization still needs coverage. SHA-384 timing, X.509 encoding and integration, review of compiled call paths and matching HMAC and SHA-2 dependencies require separate evidence.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/PBMAC1/README.md) · [Technical analysis](../../Assurance/Components/SHA2/Analysis/README.md) · [Coverage](../../Assurance/Components/SHA2/Results/coverage.json) · [Timing](../../Assurance/Components/SHA2/Results/timing.json) · [Formal checks](../../Assurance/Components/SHA2/Results/formal.json) · [Performance](../../Assurance/Components/SHA2/Results/performance.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/SHA2/Results/README.md) · [Results](../../Assurance/Components/SHA2/Results/results.json) · [Artifact register](../../Assurance/Components/SHA2/Results/artifacts.json) · [Retention inventory](../../Assurance/Components/SHA2/Results/retention-inventory.json) |
| Recorded runs | [49221157140](https://github.com/QRCS-CORP/QSC/actions/runs/49221157140) |
| Which conclusions apply? | [Claims](../../Assurance/Components/SHA2/Results/claims.json) · [Method applicability](../../Assurance/Components/SHA2/Results/applicability.json) · [Dependencies](../../Assurance/Components/SHA2/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
