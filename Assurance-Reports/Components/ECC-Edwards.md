# Montgomery key agreement and Edwards signatures

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/ECC-P/Results/README.md) · [Results](../../Assurance/Components/ECC-P/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**The evaluated X25519, X448, Ed25519 and Ed448 interfaces completed 864 native group executions and 144 independent reference comparisons.** These results cover two selector families across 18 profiles.

X25519 and X448 let two parties agree on key material. Ed25519 and Ed448 let a recipient verify a signed message. The test record separates the two operations.

[Qualification decision](../../Assurance/qualification-status.json#L990) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

The generic and curve-specific interfaces provide Montgomery key agreement with X25519 and X448 and Edwards signatures with Ed25519 and Ed448. The suite exercised key generation, agreement, signing, verification, lifecycle and rejection cases.

| QSA-10B | Evaluated configuration |
|---|---|
| Revisions | Production [edaab8be](https://github.com/QRCS-CORP/QSC/commit/edaab8bed402a08d1c2716492545553abf59afb0) · Native profiles [f8fc36b0](https://github.com/QRCS-CORP/QSC/commit/f8fc36b0568f532c33b5e67fc1ac9de8a0a5d94e) · Bounded analysis [aeebd6f3](https://github.com/QRCS-CORP/QSC/commit/aeebd6f3b1510dc0411a4c14d0ba5ce770bca725) · Corrected binary analysis [b4ba88df](https://github.com/QRCS-CORP/QSC/commit/b4ba88df0b212149768d5cada3d843fe79a83869) |
| Platforms and builds | The shared prime-field and Edwards matrix used Linux x64 GCC and Clang, Windows x64 MSVC, Linux ARM64 GCC and Apple Clang ARM64. Eleven release and seven sanitizer profiles completed. |

The two curve reports share native jobs and analytical targets. The per-family results identify the relevant functions.

## 2. How the review evaluated the implementation

Independent synthetic fixtures from Python cryptography and its OpenSSL backend checked expected outputs alongside native lifecycle and rejection cases. The separate bounded models address selected arithmetic and encoding properties.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Interface coverage | Each selector completed 24 native groups and four reference comparisons per profile. The functional and reference register contains 28 stable identifiers. |
| Shared timing | The 220 hosted timing screens stayed below the absolute Welch t threshold of 4.5. These are the same observations reported for the prime-field campaign. |
| Shared models and helpers | The 18 bounded model queries found no counterexample under their assumptions. Four C helper and control checks completed and 14 standalone binary screens passed. |
| Whole-call verification | All 25 bounded C attempts reached the resource limit. Of 60 binary queries, 38 remained incomplete or unproved, 15 required review and seven reached a resource limit. |

## 4. Final technical security assessment

The measured interfaces agreed with the independent reference for the selected key agreement and signature cases. Helper proofs and timing screens address specific operations under the recorded input and build conditions.

The shared analytical totals count once across both curve reports. Whole-call source and binary proofs, executable coverage, dedicated static and fuzz analysis, design evaluation and acceptance of the matching SHA-2, SHAKE, randomness and memory dependencies remain open.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/ECC-Edwards/README.md) · [Technical analysis](../../Assurance/Components/ECC-P/Analysis/README.md) · [Coverage](../../Assurance/Components/ECC-P/Results/coverage.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/ECC-P/Results/README.md) · [Results](../../Assurance/Components/ECC-P/Results/results.json) · [Artifact register](../../Assurance/Components/ECC-P/Results/artifacts.json) |
| Recorded runs | [49982946532](https://github.com/QRCS-CORP/QSC/actions/runs/49982946532) · [49986589073](https://github.com/QRCS-CORP/QSC/actions/runs/49986589073) |
| Which conclusions apply? | [Claims](../../Assurance/Components/ECC-Edwards/Results/claims.json) · [Method applicability](../../Assurance/Components/ECC-Edwards/Results/applicability.json) · [Dependencies](../../Assurance/Components/ECC-P/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
