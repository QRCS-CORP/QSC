# ChaCha20 and ChaCha20-Poly1305

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/ChaCha/Results/README.md) · [Results](../../Assurance/Components/ChaCha/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**The ChaCha20 stream and authenticated record interfaces passed all recorded functional and state checks.** The campaign assessed the 256-bit RFC 8439 profile and the separate 128-bit compatibility profile.

The stream interface encrypts bytes, while the authenticated interface also checks records. The campaign evaluated both roles and tracked the state used between calls.

[Qualification decision](../../Assurance/qualification-status.json#L580) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

ChaCha20 provides stream encryption. ChaCha20-Poly1305 adds message authentication for records. The standard designation applies to the 256-bit construction only. The shared campaign also measured Poly1305 separately.

| QSA-16 | Evaluated configuration |
|---|---|
| Revisions | Production [8d2ed568](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46) · Qualification [f81cb304](https://github.com/QRCS-CORP/QSC/commit/f81cb304d64678a080aab9c2e701096a9c87d572) |
| Platforms and builds | The native jobs included GCC and Clang scalar, AVX, AVX2, AVX-512 and ARM configurations, plus scalar MSVC. Timing and formal checks used the individual builds listed in their records. |

ChaCha and Poly1305 share one campaign. The combined authenticated-encryption checks exercise both functions.

## 2. How the review evaluated the implementation

Independent computations and known-answer examples checked the stream and authenticated outputs. Separate state tests examined operation across calls. Timing measurements used short and long stream inputs and short authenticated records, while bounded and compiled-code checks examined selected operations.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Stream processing | The two ChaCha functional groups and two state groups each passed all 26 executions, for 104 passing stream group executions. |
| Authenticated records | Five authenticated record groups each passed 26 executions, including the known-answer comparison [QSA-AEAD-FUNC-001-KAT](../../Assurance/Components/ChaCha/Results/Tests/QSA-AEAD-FUNC-001-KAT.json). The shared total of 312 groups includes 78 standalone Poly1305 executions. |
| Timing | Eight stream measurements at 64 and 8,320 bytes and five authenticated record measurements at 17 bytes detected no timing difference under the recorded conditions. |
| Formal checks | [QSA-CHACHA-BMC-001](../../Assurance/Components/ChaCha/Results/Tests/QSA-CHACHA-BMC-001.json) and [QSA-AEAD-BMC-001](../../Assurance/Components/ChaCha/Results/Tests/QSA-AEAD-BMC-001.json) each verified 4,670 bounded checks. BINSEC verified both corresponding targets under their execution models. |
| Dynamic checks | [QSA-AEAD-FUZZ-001](../../Assurance/Components/ChaCha/Results/Tests/QSA-AEAD-FUZZ-001.json) and [QSA-AEAD-THREAD-001](../../Assurance/Components/ChaCha/Results/Tests/QSA-AEAD-THREAD-001.json) each ran once. The individual records still mark review as pending. |

## 4. Final technical security assessment

The comparisons and state checks support the tested stream and authenticated record behaviour under the recorded profiles. Applications must use a unique nonce for each message under a given key, observe the counter limit and use each Poly1305 key only once.

Broader acceptance requires review of the dynamic results, additional standards examples, analysis of the compiled implementation across call paths and confirmation of the matching dependencies.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/ChaCha/README.md) · [Technical analysis](../../Assurance/Components/ChaCha/Analysis/README.md) · [Design basis](../../Assurance/Components/ChaCha/Design/README.md) · [Coverage](../../Assurance/Components/ChaCha/Results/coverage.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/ChaCha/Results/README.md) · [Results](../../Assurance/Components/ChaCha/Results/results.json) · [Artifact register](../../Assurance/Components/ChaCha/Results/artifacts.json) |
| Recorded runs | [49215961666](https://github.com/QRCS-CORP/QSC/actions/runs/49215961666) |
| Which conclusions apply? | [Claims](../../Assurance/Components/ChaCha/Results/claims.json) · [Method applicability](../../Assurance/Components/ChaCha/Results/applicability.json) · [Dependencies](../../Assurance/Components/ChaCha/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
