# Prime-field elliptic curve assurance and verification evidence

The prime-field interfaces expose key agreement and digital signatures. The review compared the generic and curve-specific calls with independently calculated results.

The P-256, P-384 and P-521 work completed 1,674 native group executions and 324 independent reference comparisons. These counts form part of the shared elliptic-curve campaign. Each conclusion applies to its curve and interface.

[Methods, results and conclusion](../../../Assurance-Reports/Components/ECC-P.md) · [Qualification decision](../../qualification-status.json#L962)

**Campaign QSA-10A | Native implementation qualification complete; selected analytical properties verified**

[Master catalogue](../../README.md) · [Edwards and Montgomery curves](../ECC-Edwards/README.md) · [Test index](Results/README.md) · [Primary evidence](Results/artifacts.json) · [Technical assessment](Analysis/README.md)

## Qualification summary

Prime-field elliptic curves (ECDH and ECDSA): 18/18 shared native jobs successful; reference, instrumented and selected analytical evidence consolidated. Evaluated scope: P-256, P-384, P-521; generic and explicit APIs; native, portable and accelerated profiles.

## 1. Technology and implementation

QSC implements elliptic curve Diffie–Hellman key agreement (ECDH) and elliptic curve digital signatures (ECDSA) on the P-256, P-384 and P-521 prime-field curves. The campaign evaluates the native generic selectors and explicit per-curve interfaces for key generation, agreement, signatures and verification, including public-fixture correspondence, state and input validation, and rejection behavior. ECDH contributes a shared secret to a higher-layer key-establishment construction; ECDSA supplies public-key signature authentication. Protocol-level composition and key-management properties are not inferred from primitive testing.

Evaluated production revision: [edaab8bed402a08d1c2716492545553abf59afb0](https://github.com/QRCS-CORP/QSC/commit/edaab8bed402a08d1c2716492545553abf59afb0). The QSA-10A/B [native qualification revision](https://github.com/QRCS-CORP/QSC/commit/f8fc36b0568f532c33b5e67fc1ac9de8a0a5d94e), [bounded analysis revision](https://github.com/QRCS-CORP/QSC/commit/aeebd6f3b1510dc0411a4c14d0ba5ce770bca725) and [corrected binary campaign revision](https://github.com/QRCS-CORP/QSC/commit/b4ba88df0b212149768d5cada3d843fe79a83869) are retained independently. No production implementation changes were made by this campaign.

### 1.1 ECDH

| Variant | Evaluated scope | Exact source |
|---|---|---|
| P-256 | Generic and explicit key generation and agreement | [ecdhp256.c](https://github.com/QRCS-CORP/QSC/blob/edaab8bed402a08d1c2716492545553abf59afb0/Source/QSC/ecdhp256.c) |
| P-384 | Generic and explicit key generation and agreement | [ecdhp384.c](https://github.com/QRCS-CORP/QSC/blob/edaab8bed402a08d1c2716492545553abf59afb0/Source/QSC/ecdhp384.c) |
| P-521 | Generic and explicit key generation and agreement | [ecdhp521.c](https://github.com/QRCS-CORP/QSC/blob/edaab8bed402a08d1c2716492545553abf59afb0/Source/QSC/ecdhp521.c) |

### 1.2 ECDSA

| Variant | Evaluated scope | Exact source |
|---|---|---|
| P-256 | Generic and explicit key generation, signing and verification | [ecdsap256.c](https://github.com/QRCS-CORP/QSC/blob/edaab8bed402a08d1c2716492545553abf59afb0/Source/QSC/ecdsap256.c) |
| P-384 | Generic and explicit key generation, signing and verification | [ecdsap384.c](https://github.com/QRCS-CORP/QSC/blob/edaab8bed402a08d1c2716492545553abf59afb0/Source/QSC/ecdsap384.c) |
| P-521 | Generic and explicit key generation, signing and verification | [ecdsap521.c](https://github.com/QRCS-CORP/QSC/blob/edaab8bed402a08d1c2716492545553abf59afb0/Source/QSC/ecdsap521.c) |

The implementation architecture exercises native, forced portable and applicable accelerated arithmetic configurations; the [profile matrix](Results/results.json) records compiler flags, preprocessor definitions, platform identity and instrumentation. Field and scalar operations, encodings, memory operations, SHA-2 and random-provider dependencies are relevant to the complete assurance case. Public fixture inputs and messages are distinguished from synthetic secret-processing inputs in the extended analysis.

## 2. Test methodology and acceptance criteria

| Test category | Method and settings |
|---|---|
| Native conformance | GCC and Clang Linux x64, MSVC Windows x64, GCC Linux ARM64 and Apple Clang ARM64; native, forced portable and accelerated profiles where applicable. |
| Independent reference | Synthetic fixed test fixtures; Python cryptography and its OpenSSL backend, with versions recorded in primary logs; local reference backend cryptography 50.0.0/OpenSSL 4.0.1. |
| Instrumented execution | Seven hosted sanitizer profiles; ASan and UBSan where supported, MSVC ASan; separate local retry retained with leak detection disabled after a local runtime failure. |
| Timing screening | 512 balanced synthetic fixture pairs per screen; selected fixed public inputs, absolute Welch threshold 4.5; 11 hosted hardware/compiler profiles. |
| Bounded mathematical models | Z3; 13 source-anchored manually translated bit-vector obligations and five abstract specification-level range/congruence models, shared with QSA-10B. |
| Bounded C-model verification | CBMC 6.10.0; actual C scalar helper contracts and complete-source API attempts, fixed public fixture lengths and explicit unwind assertions. |
| Relational binary verification | BINSEC 0.11.3, separately qualified UNISIM x86-64 decoder; selected statically linked proof carriers; bounded observations and strict completion gate. |
| Integrity | All 43 retained hosted archive digests and 3,070 internal manifest entries independently reconciled. |

## 3. Execution environment

The [execution register](Results/README.md) identifies exact profiles, source identities and corresponding primary artifacts.

## 4. Results by discipline

| QSA-10A native measure | Hosted result |
|---|---:|
| Successful native profile jobs (shared QSA-10A/B) | 18/18 |
| Release / sanitizer profiles | 11 / 7 |
| Native named group executions (prime-field selectors) | 1,674 |
| Independent reference comparisons (prime-field selectors) | 324 |
| Stable prime-field functional/reference test identifiers | 37 |

Groups represent repeated selector/configuration executions, not individual cryptographic operations. Each of the three prime-field selectors completed 31 native groups and six reference comparisons per hosted profile. The named observations and original archive identities are indexed in the [Results directory](Results/README.md).

### 3.1 Shared QSA-10A/B extended analysis

| Evidence measure | Recorded outcome |
|---|---:|
| Separate native and extended-analysis jobs, including current CBMC and BINSEC campaigns | 39/39 completed |
| Hosted timing screens | 220/220; no threshold crossing |
| Balanced fixture pairs / measured API operations | 112,640 / 225,280 |
| Bounded SMT obligations | 18/18 UNSAT counterexample queries |
| Standalone binary helper screens | 14 passed; 4 not executed |
| CBMC bounded scalar-helper and control proof completions | 4 |
| CBMC whole-call attempts | 25; resource limits reached |
| BINSEC positive-control executions | 3/3 completed |
| Whole-call relational queries | 60; no complete proofs |
| Retained primary archives | 43, including 4 historical/superseded records |
| Archive members / manifest entries verified | 3,132 / 3,070 |

These shared campaign totals are reported once across QSA-10A/B. The timing measurements, exact bounded helper properties and relational screens establish the documented properties within their selected operation and model scope. The complete-call queries have unresolved proof dispositions; their outcomes and resource limits are detailed in the [technical assessment](Analysis/README.md).

### 3.2 Coverage and applicability

The native test-group matrix records functional coverage of the evaluated interfaces. The [coverage register](Results/coverage.json), [applicability](Results/applicability.json) and [dependencies](Results/dependency-map.json) distinguish this from executable source coverage, dedicated static analysis and fuzz qualification.

## 5. Technical assessment

The independent reference correspondence, generic and explicit interface regression, and instrumented execution provide positive implementation evidence for the assessed ECDH and ECDSA configurations. The extended campaign establishes scoped model and helper properties and measures timing variation under the recorded conditions. Complete mathematical construction-security proofs, exhaustive semantic and binary constant-time verification, and inherited upstream property acceptance remain separate obligations.

## 6. Evidence and reproduction

| Record | Description |
|---|---|
| [Test index](Results/README.md) | Stable test identifiers and hosted observations |
| [Results](Results/results.json) | Profile matrix, quantitative metrics and dispositions |
| [Archive register](Results/artifacts.json) | Original artifact digests, identities and manifest verification |
| [Native workflow](https://github.com/QRCS-CORP/QSC/blob/f8fc36b0568f532c33b5e67fc1ac9de8a0a5d94e/.github/workflows/assurance-ecc.yml) | Exact executed native qualification |
| [Analysis workflow](https://github.com/QRCS-CORP/QSC/blob/aeebd6f3b1510dc0411a4c14d0ba5ce770bca725/.github/workflows/assurance-ecc-analysis.yml) | Source-pinned bounded models and timing screening |
| [CBMC execution](https://github.com/QRCS-CORP/QSC/actions/runs/49982946532) | Original complete-source and control attempt evidence |
| [Relational binary execution](https://github.com/QRCS-CORP/QSC/actions/runs/49986589073) | Calibrated execution; aggregate proof dispositions |
| [Claims](Results/claims.json) · [Applicability](Results/applicability.json) · [Dependencies](Results/dependency-map.json) | Scope-specific property records and inherited acceptance |
| [SHA-256 manifest](SHA256SUMS) | Repository-present component evidence integrity |

The archived primary evidence is retained separately from the compact public catalogue. All quantitative outcomes refer to the pinned execution records; no new cryptographic execution is asserted by publication.

[Global integrity manifest](../../SHA256SUMS).
