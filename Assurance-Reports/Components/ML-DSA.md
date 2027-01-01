# ML-DSA digital signatures

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/ML-DSA/Results/README.md) · [Results](../../Assurance/Components/ML-DSA/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**QSC generated the expected keys and signatures and returned the expected verification decisions for all 210 applicable public examples.** An independent implementation confirmed the results for all three parameter sets.

## 1. Qualification scope

ML-DSA-44, ML-DSA-65 and ML-DSA-87 sign the message directly. The campaign covered deterministic signing and hedged signing with extra randomness, both through combined interfaces and builds that select one parameter set. Prehashed messages and internal message representative inputs fall outside this comparison.

| QSA-08A | Evaluated configuration |
|---|---|
| Revisions | Production [20bf169b](https://github.com/QRCS-CORP/QSC/commit/20bf169bd9d64af6b904e633bc97cb7674ca31fa) · Qualification [b0a95535](https://github.com/QRCS-CORP/QSC/commit/b0a95535a49315dc30f31f823ed97938e63df6ec) · Publication [43e62530](https://github.com/QRCS-CORP/QSC/commit/43e625309faaba8c2cd118dcd23f1c201b3e615d) |
| Platforms and builds | The 20 native profiles included GCC, Clang and MSVC on x86-64 and GCC and Apple Clang on ARM64. GCC and Clang recorded AVX2 code in builds that requested AVX-512. ARM64 used reference code and MSVC did not identify the compiled backend. |

## 2. How the review evaluated the implementation

Fixed seeds and signing inputs allowed a byte comparison with NIST ACVP examples and the independent dilithium-py implementation. Separate checks recovered messages from signed data, exercised context limits and submitted invalid inputs to verify rejection.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Signing and verification | All 17,040 native cases passed across 960 groups, with 5,680 case executions per parameter set. |
| Independent comparison | The 852 reference executions included repeated configurations and functional checks. The 210 distinct public fixtures cover key generation, signing and verification. |
| Input handling | The campaign completed 384 sanitizer groups and 20,000 fuzzing calls split equally between scalar and AVX2 code. |
| Coefficient encoding | [QSA-MLDSA-CBMC-001](../../Assurance/Components/ML-DSA/Results/Tests/QSA-MLDSA-CBMC-001.json) and [QSA-MLDSA-CBMC-002](../../Assurance/Components/ML-DSA/Results/Tests/QSA-MLDSA-CBMC-002.json) each verified 7,658 bounded checks for encoding and recovering eta and t1 coefficients respectively. BINSEC verified the selected compiled eta codec under its execution model. |
| Timing | Four observations of scalar eta packing and recovery covered 4,199,076 samples. The largest absolute Welch t statistic was 2.110, below the screening threshold of 10. |

## 4. Final technical security assessment

Exact signature agreement and rejection checks support use of the tested pure-message signing and verification interfaces within the recorded profiles. The encoding results give specific evidence for coefficient recovery, while the timing measurements cover only part of signing.

Broader acceptance requires leakage analysis of complete signing operations, review of release code and dispatch, additional API and key lifetime checks and confirmation of the exact SHAKE, utility and randomness dependencies.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/ML-DSA/README.md) · [Technical analysis](../../Assurance/Components/ML-DSA/Analysis/README.md) · [Coverage](../../Assurance/Components/ML-DSA/Results/coverage.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/ML-DSA/Results/README.md) · [Results](../../Assurance/Components/ML-DSA/Results/results.json) · [Artifact register](../../Assurance/Components/ML-DSA/Results/artifacts.json) |
| Recorded runs | [49895574483](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) · [49895574453](https://github.com/QRCS-CORP/QSC/actions/runs/49895574453) · [49895574647](https://github.com/QRCS-CORP/QSC/actions/runs/49895574647) |
| Which conclusions apply? | [Claims](../../Assurance/Components/ML-DSA/Results/claims.json) · [Method applicability](../../Assurance/Components/ML-DSA/Results/applicability.json) · [Dependencies](../../Assurance/Components/ML-DSA/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
