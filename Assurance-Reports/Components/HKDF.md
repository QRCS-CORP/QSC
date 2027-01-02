# HKDF key derivation with SHA-2

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/SHA2/Results/README.md) · [Results](../../Assurance/Components/SHA2/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**HKDF produced the expected extracted keys and expanded output for all three SHA-2 variants.** The comparisons included empty salt and context inputs and output requests from zero to the maximum permitted length.

HKDF derives key material in two stages. Checking the intermediate key separately from the final bytes helps identify where a disagreement begins.

[Qualification decision](../../Assurance/qualification-status.json#L416) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

HKDF-SHA-256, HKDF-SHA-384 and HKDF-SHA-512 use HMAC to extract a key from input key material and expand it into the requested number of bytes. The expansion counter limits each request to 255 digest blocks.

| QSA-02 | Evaluated configuration |
|---|---|
| Revisions | Production [8d2ed568](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46) · Qualification [2c9b2675](https://github.com/QRCS-CORP/QSC/commit/2c9b2675cf4bda95942c7d296d8a065b7629ae8c) |
| Platforms and builds | The 17 shared QSA-02 profiles covered scalar and accelerated GCC and Clang builds on x86-64 and ARM64, plus scalar MSVC on Windows. Timing measurements focused on scalar expansion. |

SHA-2, HMAC, HKDF and PBMAC1 share a campaign. Count the 39 jobs once across the four reports.

## 2. How the review evaluated the implementation

The campaign checked RFC 5869 case 1 and compared extraction and expansion separately with independent calculations. This distinguishes a mismatch in the initial key from a mismatch in the bytes produced by later expansion blocks. Bounded checks also exercised invalid output sizes.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Reference comparison | All three variants agreed with the independent calculations, including empty salt and empty information fields. [QSA-HKDF-FUNC-256](../../Assurance/Components/SHA2/Results/Tests/QSA-HKDF-FUNC-256.json), [QSA-HKDF-FUNC-384](../../Assurance/Components/SHA2/Results/Tests/QSA-HKDF-FUNC-384.json) and [QSA-HKDF-FUNC-512](../../Assurance/Components/SHA2/Results/Tests/QSA-HKDF-FUNC-512.json) each recorded 42 observations. |
| Output boundaries | The checks included zero output bytes and maximum requests of 8,160 bytes for SHA-256, 12,240 for SHA-384 and 16,320 for SHA-512. |
| Invalid sizes | [QSA-HKDF-CBMC-001](../../Assurance/Components/SHA2/Results/Tests/QSA-HKDF-CBMC-001.json) verified the selected rejection rules for oversized expansion requests and undersized extraction output buffers. |
| Expansion timing | Six scalar expansion measurements detected no timing difference under the recorded conditions. |

## 4. Final technical security assessment

The stage-by-stage comparisons support key derivation over the tested inputs and the bounded checks support the selected length limits. The application remains responsible for supplying suitable input key material and selecting the context for each derived key.

The reference cases with empty salt or context leave the null pointer path for zero-length input key material untested. Broader acceptance requires resolving that case, reviewing the remaining short-output paths and compiled callers and confirming the matching HMAC and SHA-2 configurations.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/HKDF/README.md) · [Technical analysis](../../Assurance/Components/SHA2/Analysis/README.md) · [Coverage](../../Assurance/Components/SHA2/Results/coverage.json) · [Timing](../../Assurance/Components/SHA2/Results/timing.json) · [Formal checks](../../Assurance/Components/SHA2/Results/formal.json) · [Performance](../../Assurance/Components/SHA2/Results/performance.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/SHA2/Results/README.md) · [Results](../../Assurance/Components/SHA2/Results/results.json) · [Artifact register](../../Assurance/Components/SHA2/Results/artifacts.json) · [Retention inventory](../../Assurance/Components/SHA2/Results/retention-inventory.json) |
| Recorded runs | [49221157140](https://github.com/QRCS-CORP/QSC/actions/runs/49221157140) |
| Which conclusions apply? | [Claims](../../Assurance/Components/SHA2/Results/claims.json) · [Method applicability](../../Assurance/Components/SHA2/Results/applicability.json) · [Dependencies](../../Assurance/Components/SHA2/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
