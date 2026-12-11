# QSC Cryptographic Assurance and Verification Evidence

QRCS Corporation maintains a traceable cryptographic implementation assurance programme for QSC. Independent reference testing, memory and arithmetic instrumentation, source coverage, static analysis, statistical timing measurements, bounded C-model verification and relational machine-code verification establish complementary evidence about each evaluated implementation. Every component report identifies the exact scope, method, settings, result and primary evidence, with direct access to the original execution artifacts.

**Qualification source:** [`9f152147ba5cec62b443753dad9df3e1886da880`](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880)

[Machine-readable catalogue](index.json) · [Claim register](claims.json) · [Applicability](applicability.json) · [Dependencies](dependency-map.json) · [Integrity review](integrity-review.json) · [SHA-256 manifest](SHA256SUMS)

## Qualified technology catalogue

| Primitive or family | Evaluated scope | Campaign status | Detailed evidence |
|---|---|---|---|
| Advanced Encryption Standard and associated modes | AES-128, AES-256, ECB, CBC, CTR-BE, CTR-LE, GCM, HBA-256, PKCS#7 | 21/21 extended jobs successful; publication review open | [Report](Components/AES/README.md) · [Test index](Components/AES/Results/README.md) |
| SHA-3 and Keccak-f[1600] | SHA3-256, SHA3-512, SHA3-128 extension, Keccak-f[1600] | QSA-01E archive accepted; publication approval pending | [Report](Components/SHA3/README.md) · [Test index](Components/SHA3/Results/README.md) |
| SHAKE extendable-output functions | SHAKE128, SHAKE256, SHAKE512 extension, scalar x4/x8 | QSA-01E archive accepted; publication approval pending | [Report](Components/SHAKE/README.md) · [Test index](Components/SHAKE/Results/README.md) |
| cSHAKE customizable extendable-output functions | cSHAKE128, cSHAKE256, cSHAKE512 extension | QSA-01E archive accepted; publication approval pending | [Report](Components/CSHAKE/README.md) · [Test index](Components/CSHAKE/Results/README.md) |
| KMAC and KMACXOF message authentication | KMAC128/256/512, KMACXOF128/256/512, scalar x4/x8 | QSA-01E archive accepted; publication approval pending | [Report](Components/KMAC/README.md) · [Test index](Components/KMAC/Results/README.md) |

[Consolidated Keccak family report](Components/Keccak/README.md) links the shared permutation and the four construction-specific campaigns. Other QSC primitives are not designated qualified by this catalogue.

## Qualification metrics

| Measure | Keccak family QSA-01 | AES QSA-03 |
|---|---:|---:|
| Functional case/record executions (release and instrumented builds) | 34,558 | 212,316 |
| Named functional groups per build | 59 across four subjects | 14 core; 16 extended |
| Timing target IDs, excluding controls | 25 | 16 |
| CBMC target IDs, excluding controls | 25 | 8 |
| BINSEC target IDs, excluding controls | 23 | 8 |
| Extended compiler/backend jobs | Scalar campaign | 11/11 |
| Extended timing jobs | Not part of QSA-01 | 8/8 |
| Consolidated extended total jobs | Not comparable | 21/21 |

AES also recorded 9,369 extended coverage reference-record executions. Across the five component pages, 232 stable test identifiers resolve to 1,128 indexed execution records, including controls, repeated profiles and analysis records. Counts retain their original units. Case executions, test groups, timing observations, proof properties and CI jobs are not combined into a synthetic test total. The six original AES CBMC target outcomes are recovered from the retained CI transcript; their original solver archive was unavailable.

## Verification disciplines and test discovery

| Discipline | Evaluation purpose | Component evidence |
|---|---|---|
| FUNCTIONAL | Reference equivalence, known-answer, boundary and negative cases; instrumented build outcomes | [AES](Components/AES/README.md#functional) · [SHA3](Components/SHA3/README.md#functional) · [SHAKE](Components/SHAKE/README.md#functional) · [CSHAKE](Components/CSHAKE/README.md#functional) · [KMAC](Components/KMAC/README.md#functional) |
| STATIC | GCC analyzer diagnostic register and disposition | [AES](Components/AES/README.md#static) · [SHA3](Components/SHA3/README.md#static) |
| COVERAGE | Source/function/branch measurements with exact denominators | [AES](Components/AES/README.md#coverage) · [SHA3](Components/SHA3/README.md#coverage) · [SHAKE](Components/SHAKE/README.md#coverage) · [CSHAKE](Components/CSHAKE/README.md#coverage) · [KMAC](Components/KMAC/README.md#coverage) |
| TIMING | Dudect measurements and qualified controls | [AES](Components/AES/README.md#timing) · [SHA3](Components/SHA3/README.md#timing) · [SHAKE](Components/SHAKE/README.md#timing) · [CSHAKE](Components/CSHAKE/README.md#timing) · [KMAC](Components/KMAC/README.md#timing) |
| CBMC | Bounded C-model properties with exact models and unwinding obligations | [AES](Components/AES/README.md#cbmc) · [SHA3](Components/SHA3/README.md#cbmc) · [SHAKE](Components/SHAKE/README.md#cbmc) · [CSHAKE](Components/CSHAKE/README.md#cbmc) · [KMAC](Components/KMAC/README.md#cbmc) |
| BINSEC | Relational binary verification for selected entry points | [AES](Components/AES/README.md#binsec) · [SHA3](Components/SHA3/README.md#binsec) · [SHAKE](Components/SHAKE/README.md#binsec) · [CSHAKE](Components/CSHAKE/README.md#binsec) · [KMAC](Components/KMAC/README.md#binsec) |
| BINARY | Machine-code inventory and semantic review status | [AES](Components/AES/README.md#binary) · [SHA3](Components/SHA3/README.md#binary) · [SHAKE](Components/SHAKE/README.md#binary) · [CSHAKE](Components/CSHAKE/README.md#binary) · [KMAC](Components/KMAC/README.md#binary) |
| FUZZ | Bounded coverage-guided testing of applicable interfaces | [AES](Components/AES/README.md#fuzz) |

## Compiler and platform coverage

| Profile | AES release / instrumented | AES timing | Keccak QSA-01 |
|---|---|---|---|
| GCC Linux x86-64 scalar | Both HBA configurations, ASan/UBSan | Core KMAC; extended HKDF | Executed |
| Clang Linux x86-64 scalar | Both configurations, ASan/UBSan | Extended HKDF | Not part of QSA-01 |
| GCC/Clang AES-NI, VAES-256, VAES-512 | Both configurations, ASan/UBSan | Extended KMAC | Not part of QSA-01 |
| GCC/Clang ARM AES | Both configurations, ASan/UBSan | Not registered | Not part of QSA-01 |
| MSVC Windows x64 scalar | Both configurations, ASan | Not registered | Not part of QSA-01 |

Selected CBMC and BINSEC models are scalar. The functional and timing matrices do not imply that every formal target was verified across every compiler/backend. Individual records retain compiler versions, flags, CPU and architecture information, model settings and controls.

## Evidence inheritance and interpretation

The Keccak permutation supports the construction-specific hash, XOF and MAC interfaces. AES HBA uses KMAC or HKDF/HMAC with its own integration contracts. [Dependency records](dependency-map.json) define conditional evidence inheritance. The exact tested implementation, compiler configuration, and relevant binary/model compatibility govern applicability. Current-release source, header and build reconciliation is separate from execution acceptance.

## Primary evidence and reproduction

Select a component report, individual test ID, or the complete execution index to inspect recorded outcomes, runner, configuration and log links. The compact catalogue contains directly readable text and JSON. Original binary, trace, vector and model evidence is preserved by the accompanying primary evidence archives. Extract all three delivery parts into the same QSC root to establish the complete relative paths. Historical runner links are immutable; no existing runner paths have been changed.

## Integrity and publication status

The [integrity register](integrity-review.json) records independent archive digest and source-manifest verification. From the Assurance directory, `sha256sum -c SHA256SUMS` verifies the complete merged evidence package. Each original artifact has an independent digest and its result/member references. Large artifacts can instead be retained as immutable release assets after reconciling the links and registers.

QSA-01E records an accepted scalar archive. AES completed its consolidated extended execution matrix; the static diagnostic, semantic machine-code review, original core CBMC archive gap and current-release reconciliation remain publication review items. No additional cryptographic execution is asserted by this publication operation.

## Related technical documentation

This publication architecture follows QSA-INF-02 and QSA-INF-02-PUB. The [QSC repository](https://github.com/QRCS-CORP/QSC) provides source, specifications and associated technical material.
