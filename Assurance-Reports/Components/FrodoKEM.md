# FrodoKEM key encapsulation with SHAKE

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/FrodoKEM/Results/README.md) · [Results](../../Assurance/Components/FrodoKEM/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**All three salted FrodoKEM-SHAKE variants reproduced the expected digests of the public key, secret key, ciphertext and shared secret.** The generic API also reproduced the first reference case for each variant on every tested profile.

FrodoKEM establishes a shared secret through key encapsulation. The native checks compared digests of the key pair, ciphertext and shared secret with the corresponding reference record.

[Qualification decision](../../Assurance/qualification-status.json#L871) · Native functional checks complete, extended acceptance pending.

## 1. Qualification scope

FrodoKEM-640-SHAKE, FrodoKEM-976-SHAKE and FrodoKEM-1344-SHAKE were exercised through parameter-specific and compile-time selected interfaces for key generation, encapsulation and decapsulation. AES variants fall outside the campaign.

| QSA-07B | Evaluated configuration |
|---|---|
| Revisions | Production [0b097146](https://github.com/QRCS-CORP/QSC/commit/0b0971465700d73aa1bc27854e97826b07871cbf) · Qualification [f295ee0d](https://github.com/QRCS-CORP/QSC/commit/f295ee0dce36a2c336673f4f4149ae2ef2aee210) |
| Platforms and builds | Ten release profiles and eight sanitizer profiles covered GCC, Clang, MSVC and Apple Clang across scalar, AVX2, AVX-512 and ARM64 configurations. Both AVX-512 release profiles completed on hosts with the required CPU features. |

## 2. How the review evaluated the implementation

The harness initialized a deterministic random generator with byte values 0 through 47 and compared SHA3-256 digests with retained values from the Microsoft PQCrypto-LWEKE reference corpus. It also checked encoded sizes, buffer guards and agreement of the encapsulated and recovered secrets.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Reference coverage | Each release profile exercised 100 reference records per variant and each sanitizer profile exercised ten. The corpus contained 300 distinct records. |
| Interface agreement | All 18 jobs succeeded. Each variant accounted for 1,080 parameter-specific and 18 generic record executions, for 3,294 executions in total. |
| Output sizes | For the 640, 976 and 1344 variants respectively, ciphertexts occupied 9,752, 15,792 and 21,696 bytes and shared secrets occupied 16, 24 and 32 bytes. |
| Memory checks | All 48 sanitizer groups completed without a reported sanitizer failure across 264 record executions. Linux and macOS used address and undefined behaviour checks, while Windows used address checks. |

## 4. Final technical security assessment

The digest comparisons and buffer checks support native functional conformance for the three tested SHAKE variants. The generic interface has a narrower basis for comparison because it repeats just the first record for each variant.

Extended acceptance requires regeneration of the reference data, an independent implementation comparison, broader API, lifecycle and concurrency checks, static and coverage analysis, fuzzing and fault checks, timing and formal analysis, release code review and matching dependency evidence.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/FrodoKEM/README.md) · [Technical analysis](../../Assurance/Components/FrodoKEM/Analysis/README.md) |
| Where are the original observations? | [Test index](../../Assurance/Components/FrodoKEM/Results/README.md) · [Results](../../Assurance/Components/FrodoKEM/Results/results.json) · [Artifact register](../../Assurance/Components/FrodoKEM/Results/artifacts.json) |
| Recorded runs | [49940506409](https://github.com/QRCS-CORP/QSC/actions/runs/49940506409) |
| Which conclusions apply? | [Claims](../../Assurance/Components/FrodoKEM/Results/claims.json) · [Method applicability](../../Assurance/Components/FrodoKEM/Results/applicability.json) · [Dependencies](../../Assurance/Components/FrodoKEM/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
