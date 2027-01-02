# Prime-field key agreement and signatures

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/ECC-P/Results/README.md) · [Results](../../Assurance/Components/ECC-P/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**QSC recorded 324 independent reference comparisons for P-256, P-384 and P-521.** The generic and curve-specific interfaces completed 1,674 native group executions across the shared profile matrix.

The prime-field interfaces expose key agreement and digital signatures. The review compared the generic and curve-specific calls with independently calculated results.

[Qualification decision](../../Assurance/qualification-status.json#L962) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

The assessment covers ECDH key generation and shared secret agreement, ECDSA signing and verification, and the selected input validation and rejection cases for all three curves.

| QSA-10A | Evaluated configuration |
|---|---|
| Revisions | Production [edaab8be](https://github.com/QRCS-CORP/QSC/commit/edaab8bed402a08d1c2716492545553abf59afb0) · Native profiles [f8fc36b0](https://github.com/QRCS-CORP/QSC/commit/f8fc36b0568f532c33b5e67fc1ac9de8a0a5d94e) · Bounded analysis [aeebd6f3](https://github.com/QRCS-CORP/QSC/commit/aeebd6f3b1510dc0411a4c14d0ba5ce770bca725) · Corrected binary analysis [b4ba88df](https://github.com/QRCS-CORP/QSC/commit/b4ba88df0b212149768d5cada3d843fe79a83869) |
| Platforms and builds | The 18 profiles shared with the Edwards and Montgomery campaign included 11 release and seven sanitizer builds on Linux x64 and ARM64, Windows x64 and macOS ARM64. Native, forced portable and selected accelerated arithmetic paths were included. |

The two curve reports share native jobs and analytical targets. The per-family results identify the relevant functions.

## 2. How the review evaluated the implementation

Fixed synthetic fixtures were compared with Python cryptography and its OpenSSL backend. Running each selector separately checks that the generic interface and the explicit curve operations produce the expected results.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Per-curve execution | Each of three selectors completed 31 native groups and six independent comparisons per profile. The register contains 37 stable functional and reference identifiers. |
| Shared timing measurements | None of the 220 screens across 11 configurations crossed the absolute Welch t threshold of 4.5. Each screen used 512 balanced fixture pairs. |
| Shared bounded models | All 18 counterexample queries resolved as unsatisfiable. Thirteen queries covered manually translated source properties and five covered abstract arithmetic relations. |
| Shared helper verification | Four completed C checks covered two scalar helper contracts using two methods. Fourteen standalone binary helper screens passed and four unsupported configurations did not run. |
| Whole calls | All 25 C verification attempts reached the resource limit. The 60 relational binary queries produced no complete proof. |

## 4. Final technical security assessment

The native and independent results support the tested key agreement and signature behaviour across the three prime-field selectors. The bounded results apply to the selected models and helpers, and the timing observations apply to the measured operations.

The extended results are shared with the Edwards and Montgomery campaign and count once. Whole-call source and binary verification, executable coverage, dedicated static and fuzz analysis, design evaluation and acceptance of matched dependencies remain open.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/ECC-P/README.md) · [Technical analysis](../../Assurance/Components/ECC-P/Analysis/README.md) · [Coverage](../../Assurance/Components/ECC-P/Results/coverage.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/ECC-P/Results/README.md) · [Results](../../Assurance/Components/ECC-P/Results/results.json) · [Artifact register](../../Assurance/Components/ECC-P/Results/artifacts.json) |
| Recorded runs | [49982946532](https://github.com/QRCS-CORP/QSC/actions/runs/49982946532) · [49986589073](https://github.com/QRCS-CORP/QSC/actions/runs/49986589073) |
| Which conclusions apply? | [Claims](../../Assurance/Components/ECC-P/Results/claims.json) · [Method applicability](../../Assurance/Components/ECC-P/Results/applicability.json) · [Dependencies](../../Assurance/Components/ECC-P/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
