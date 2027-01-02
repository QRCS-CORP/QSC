# Advanced Encryption Standard and associated modes | QSA-03

AES encrypts fixed-size blocks. The selected mode determines how a caller processes a longer message and, in authenticated modes, checks whether it changed.

The 26 jobs compared encrypted and recovered bytes, checked mode-specific state and exercised authentication decisions. All 764 recorded groups passed across 11 profiles. QRCS accepted the automated checks on the measured builds. The result applies to the mode, implementation and instruction set named in each record.

[Methods, results and conclusion](../../../Assurance-Reports/Components/AES.md) · [Qualification decision](../../qualification-status.json#L44)

[Assurance catalogue](../../README.md) · [Execution evidence](Results/README.md) · [Technical assessment](Analysis/README.md) · [Claims](Results/claims.json)

## Qualification summary

The QSC AES implementation provides standardized block-cipher operations and encryption modes, together with the HBA authenticated-encryption construction. Its qualification combines independent functional references, cross-platform execution, instrumented builds, statistical timing analysis, bounded verification and compiled-code verification.

The current source-pinned campaign completed all six workflows and 26 intended jobs. The eleven compiler/backend profiles include both HBA configurations in the extended functional campaign. All 764 registered release and sanitizer group executions passed.

| Current evidence | Outcome |
|---|---:|
| Workflows / jobs | 6/6 / 26/26 |
| Release and sanitizer named group executions | 764/764 |
| Production timing target/profile executions | 58/58 without threshold crossing |
| Maximum production absolute t-statistic | 3.621476 |
| Timing controls | 18/18 qualified |
| CBMC / BINSEC distinct verified production target IDs | 8 / 8 |
| Downloaded primary archives, including superseded attempt | 27 |

Production revision: [59c71450e00eb0d336fd5fe373176447df57e377](https://github.com/QRCS-CORP/QSC/commit/59c71450e00eb0d336fd5fe373176447df57e377). Qualification revision: [1a46e3ef649212280127b6856efc821c581a1b43](https://github.com/QRCS-CORP/QSC/commit/1a46e3ef649212280127b6856efc821c581a1b43).

[Current execution evidence](Results/README.md#current-qualification-executions) · [Current machine-readable qualification](Results/current-qualification.json) · [Technical assessment](Analysis/README.md) · [Archive retention](../../Common/Reports/StatusReconciliation/aes-archive-retention.json)

The following historical measurements retain their original source and execution identities. They are not added to the current requalification counts.

### Historical qualification overview

| Measurement | Result |
|---|---:|
| Extended campaign jobs | 21/21 successful |
| Compiler/backend profiles | 11 |
| Core / extended functional groups per build | 14 / 16 |
| Extended release and sanitizer reference-record executions | 206,118 |
| Production timing observations | 57,987,240 |
| Maximum absolute timing t-statistic | 4.583 |
| Verified CBMC / BINSEC target IDs | 8 / 8 |
| Fuzz executions | 200,000 |

## 1. Technology and implementation

QSC implements AES-128 and AES-256 with scalar, AES-NI, VAES-256, VAES-512 and ARM AES backends. The qualification covers ECB, CBC (direct block and PKCS#7 padded), CTR with big- and little-endian counter progression, GCM, and HBA-256 with KMAC or HKDF/HMAC-SHA256.

The standards basis is FIPS 197 (AES), SP 800-38A (ECB, CBC and CTR) and SP 800-38D (GCM). HBA and the little-endian CTR contract are evaluated against separately identified reference contracts.

| Mode or construction | Qualified variants and properties |
|---|---|
| ECB | AES-128 and AES-256 block encryption and decryption against reference outputs |
| CBC | AES-128 and AES-256 direct-block and PKCS#7-padded operation, including padding validation |
| CTR | AES-128 and AES-256 with big-endian and little-endian counter progression |
| GCM | AES-128 and AES-256 authenticated encryption and verification, including tag handling |
| HBA-256 | KMAC and HKDF/HMAC-SHA256 configurations; authenticated encryption and associated-data processing |

The scalar and instruction-accelerated paths provide the same registered functional contracts. The qualification examines agreement across these paths, memory and arithmetic behavior, mode-specific boundaries and authentication behavior, and selected secret-dependent timing and machine-code properties.

Historical tested source: [9f152147ba5cec62b443753dad9df3e1886da880](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880). Implementation: [aes.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/aes.c), [aes.h](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/aes.h).

## 2. Test methodology and acceptance criteria

| Discipline | Method and acceptance objective |
|---|---|
| Functional | Independent reference comparisons, mode roundtrips, counter advancement, padding and negative authentication cases; all named groups must pass. |
| Sanitizers | ASan and UBSan on GCC/Clang; ASan on MSVC; instrumented functional execution. |
| Coverage | GCC gcov, selected API and translation-unit measurements. |
| Timing | Dudect fixed-zero versus deterministic pseudorandom classes with identical public length. |
| CBMC | Version 6.8.0; bounded C-model checks using arbitrary fixture bytes, fixed public lengths and explicit unwinding. |
| BINSEC | Version 0.11.3; relational control-flow and memory-address verification of selected scalar executable entries. |
| Static analysis | GCC analyzer; technical disposition of reported diagnostics. |
| Binary review | Compiled-code inventories and disassembly. |
| Fuzzing | Clang scalar instrumented campaigns for both HBA configurations. |

## 3. Execution environment

The historical compiler/backend matrix comprises eleven profiles. Versions shown are those recorded for that matrix; current job settings are identified in the [current execution register](Results/README.md#current-qualification-executions).

| Compiler | Backends | Version |
|---|---|---|
| GCC | scalar, AES-NI, VAES-256, VAES-512, ARM | 14.2.0 |
| Clang | scalar, AES-NI, VAES-256, VAES-512, ARM | 18.1.3 |
| MSVC | scalar | 19.44.35230 x64 |

Core reference generation used Python cryptography 41.0.7 and OpenSSL 3.0.13. Extended reference generation used seed `0x51534103b`, with message lengths through 8,192 bytes. Exact commands and profile settings are indexed in the [execution evidence](Results/README.md).

## 4. Results by discipline

### Functional and instrumented qualification

The current qualification recorded 28 core and 736 extended named-group executions across release and sanitizer configurations; all 764 passed. The current extended campaign includes both HBA configurations. The core suite evaluates 14 named groups and the extended suite adds two mode-specific boundary groups.

| Test group | Key size or configuration | Historical indexed executions |
|---|---|---:|
| ECB | AES-128 and AES-256 | 96 |
| CBC direct blocks and padded | AES-128 and AES-256 | 192 |
| CTR big-endian and little-endian | AES-128 and AES-256 | 192 |
| GCM | AES-128 and AES-256 | 96 |
| HBA reference and authentication | HBA-256 | 48 |
| PKCS#7 padding | Valid and invalid inputs | 48 |
| HBA cumulative associated-data boundary | Extended HBA profiles | 46 |
| GCM truncated-tag boundary | Extended GCM profiles | 46 |

The indexed group counts include repeated executions of registered tests across profiles, rather than unique reference vectors. The [functional test register](Results/README.md#functional-qualification) links each individual group and its execution table.

The historical core campaign recorded 6,198 reference-record executions across release and sanitizer builds. The extended campaign recorded 206,118 across eleven profiles and both HBA configurations, with a further 9,369 in coverage runs. These are execution counts, including repeated inputs across profiles. The extended campaign completed all 21 jobs successfully. The instrumented release comparison provides functional evidence alongside the dynamic instrumentation results.

### Timing

| Production measurement | Current qualification | Historical qualification |
|---|---:|---:|
| Target/profile executions | 58 | 58 |
| Observations | See current execution evidence | 57,987,240 |
| Maximum absolute t-statistic | 3.621476 | 4.583 |
| Detection threshold | 10 | 10 |

All 58 current target/profile executions remained below the detection threshold. Nine positive and nine negative synthetic controls qualified the current measurement procedure: the positive controls are deliberately constructed measurement fixtures with distinguishable timing classes, while the negative controls exercise the expected non-detection case. These controls are separate from the AES implementation measurements.

No class-dependent timing difference was detected under the recorded measurement conditions. The historical Dudect campaign used seed `0x243f6a8885a308d3`, 50,000 requested measurements per batch, up to 21 batches, one warm-up batch and one repetition per target. Synthetic measurement controls are indexed separately from production results in the [timing execution table](Results/Executions-timing.md).

### CBMC

The current campaign verified eight distinct production target IDs using bounded C models. Seven core target IDs have replacement solver evidence from the current core workflow, and alternate HBA verification supplies the eighth. The historical executions recorded 96,464 successful property-check outcomes. The models cover selected key expansion, CTR/CBC, GCM, HBA, disposal and padding contracts. CBMC establishes the registered properties within the recorded model assumptions and unwinding bounds.

[CBMC executions](Results/Executions-cbmc.md) · [Current workflow evidence](Results/README.md#current-qualification-executions).

### BINSEC

The current campaign verified eight distinct production target IDs. The registered relational checks cover selected scalar key expansion, block operations, bulk bitslice, GCM/HBA encryption and padding inspection, including the alternate HBA configuration. The recorded models use fixed public lengths and initialized runtime assumptions to evaluate selected control-flow and memory-address properties.

[BINSEC executions](Results/Executions-binsec.md) · [Current workflow evidence](Results/README.md#current-qualification-executions).

### Source coverage

The historical GCC measurements cover selected core APIs and both extended HBA translation-unit configurations. The table retains the recorded measurement scope for each configuration.

| Scope | Lines | Branch measurement |
|---|---:|---:|
| Core selected APIs | 612/620 (98.71%) | 391/652 (59.97%) |
| Extended KMAC translation unit | 99.75% of 2,040 | 74.14% of 584 outcomes taken |
| Extended HKDF translation unit | 99.75% of 2,038 | 74.32% of 584 outcomes taken |

[Coverage register](Results/coverage.json) · [Coverage executions](Results/Executions-coverage.md)

### Static analysis

The current GCC core analyzer and both extended GCC scalar HBA configurations recorded zero diagnostics. [Static evidence](Results/Executions-static.md) preserves the earlier observations; the current run is identified in the execution index.

### Compiled-code inspection

Release disassembly and instruction inventories identify the compiled implementation paths. Selected scalar relational properties were verified; compiled-code inventories and disassembly support the continuing semantic review. [Binary execution evidence](Results/Executions-binary.md).

### Coverage-guided fuzzing

The historical Clang scalar campaigns evaluate both HBA configurations using coverage-guided input generation. Each campaign completed 100,000 executions, for 200,000 in total. [Fuzz evidence](Results/Executions-fuzz.md).

## 5. Technical security assessment

The current functional campaign establishes consistent execution of the registered AES mode contracts across the tested compiler/backend matrix, supported by the historical independent-reference comparisons. Instrumented executions and current diagnostic results provide complementary engineering evidence. The timing campaign detected no class-dependent timing difference under its recorded conditions, with all current synthetic measurement controls qualifying. Bounded and relational verification establish the registered properties for the selected models and executable entries.

These independent verification disciplines support the implementation assessment through functional agreement, dynamic instrumentation, statistical measurement and formal checks of defined properties. The standardized AES modes and the separately referenced HBA and CTR-LE contracts retain their respective design bases; implementation qualification evaluates their registered software contracts.

The current automated qualification campaign is accepted for its recorded scope. Current analyzer results and the retained supplemental solver evidence establish the recorded execution dispositions; the [technical assessment](Analysis/README.md) separates historical archival reconciliation from release-level analytical acceptance. The applicable dependency assessment is tracked in the [dependency register](../../dependency-map.json).

## 6. Evidence and reproduction

| Resource | Publication content |
|---|---|
| [Execution evidence](Results/README.md) | Current and historical execution registers, group identifiers and runner links |
| [Technical assessment](Analysis/README.md) | Findings, interpretation and analytical disposition |
| [Structured results](Results/results.json) | Machine-readable outcomes |
| [Claims](Results/claims.json) | Registered evidence-backed claims |
| [Coverage](Results/coverage.json) | Recorded source coverage |
| [Applicability](Results/applicability.json) | Accepted scope and applicability conditions |
| [Artifacts](Results/artifacts.json) | Primary evidence and provenance |
| [Global checksum manifest](../../SHA256SUMS) | Evidence integrity validation |

Use the registered test ID to locate the exact runner, configuration, source revision, original result and retained log.
