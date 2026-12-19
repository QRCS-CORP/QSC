# Advanced Encryption Standard and associated modes | QSA-03

[Assurance catalogue](../../README.md) · [Execution evidence](Results/README.md) · [Technical assessment](Analysis/README.md) · [Claims](Results/claims.json)

## Current qualification baseline

The source-pinned requalification completed six workflows and all 26 intended jobs. The accepted execution matrix covers eleven compiler/backend profiles, with both HBA configurations in the extended functional campaign.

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

[Current execution evidence](Results/README.md#current-qualification-executions) · [Technical assessment](Analysis/README.md)

The following historical measurements retain their original source and execution identities. They are not added to the current requalification counts.

## 1. Historical qualification overview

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

## 2. Technology and implementation

QSC implements AES-128 and AES-256 with scalar, AES-NI, VAES-256, VAES-512 and ARM AES backends. The qualification covers ECB, CBC (direct block and PKCS#7 padded), CTR with big- and little-endian counter progression, GCM, and HBA-256 with KMAC or HKDF/HMAC-SHA256.

The standards basis is FIPS 197, SP 800-38A and SP 800-38D. HBA and the little-endian CTR contract are evaluated against separately identified reference contracts.

Tested source: [9f152147ba5cec62b443753dad9df3e1886da880](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880). Implementation: [aes.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/aes.c), [aes.h](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/aes.h).

## 3. Test methodology and configuration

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

### Execution matrix

| Compiler | Backends | Version |
|---|---|---|
| GCC | scalar, AES-NI, VAES-256, VAES-512, ARM | 14.2.0 |
| Clang | scalar, AES-NI, VAES-256, VAES-512, ARM | 18.1.3 |
| MSVC | scalar | 19.44.35230 x64 |

Core reference generation used Python cryptography 41.0.7 and OpenSSL 3.0.13. Extended reference generation used seed `0x51534103b`, with message lengths through 8,192 bytes. Exact commands and profile settings are indexed in the [execution evidence](Results/README.md).

## 4. Results by discipline

### Functional

The core campaign recorded 6,198 reference-record executions across release and sanitizer builds. The extended campaign recorded 206,118 across eleven profiles and both HBA configurations, with a further 9,369 in coverage runs. These are execution counts, including repeated inputs across profiles. The extended campaign completed all 21 jobs successfully. The two Clang scalar fuzz campaigns completed 100,000 executions each.

### Timing

| Production measurement | Result |
|---|---:|
| Target/profile executions | 58 |
| Observations | 57,987,240 |
| Maximum absolute t-statistic | 4.583 |
| Detection threshold | 10 |

No timing difference was detected under the recorded conditions. Dudect used seed `0x243f6a8885a308d3`, 50,000 requested measurements per batch, up to 21 batches, one warm-up batch and one repetition per target. Synthetic measurement controls are indexed separately from production results in the [timing execution table](Results/Executions-timing.md).

### CBMC

CBMC recorded eight verified target IDs and 96,464 successful property-check outcomes across the verified target executions. The models cover selected key expansion, CTR/CBC, GCM, HBA, disposal and padding contracts.

### BINSEC

BINSEC recorded eight verified target IDs covering selected scalar key expansion, block operations, bulk bitslice, GCM/HBA encryption and padding inspection, including the alternate HBA configuration. The recorded models use fixed public lengths and initialized runtime assumptions.

### Coverage

| Scope | Lines | Branch measurement |
|---|---:|---:|
| Core selected APIs | 612/620 (98.71%) | 391/652 (59.97%) |
| Extended KMAC translation unit | 99.75% of 2,040 | 74.14% of 584 outcomes taken |
| Extended HKDF translation unit | 99.75% of 2,038 | 74.32% of 584 outcomes taken |

[Coverage register](Results/coverage.json) · [Coverage executions](Results/Executions-coverage.md)

### Static

The current GCC core analyzer and both extended GCC scalar HBA configurations recorded zero diagnostics. [Static evidence](Results/Executions-static.md) preserves the earlier observations; the current run is identified in the execution index.

### Binary

Release disassembly and instruction inventories identify the compiled implementation paths. Selected scalar relational properties were verified; comprehensive semantic review remains an analytical obligation.

### Fuzz

The two Clang scalar HBA configurations each completed 100,000 coverage-guided executions in the historical campaign. [Fuzz evidence](Results/Executions-fuzz.md).

## 5. Technical security assessment

The recorded functional campaign establishes reference agreement across the tested mode contracts and compiler/backend matrix. The timing campaign establishes no detected class-dependent timing difference under its recorded measurement conditions. The bounded and relational verification campaigns establish their registered properties for the selected models and executable entries. Together these results provide complementary implementation evidence for the tested AES configurations.

The [technical assessment](Analysis/README.md) records the remaining review obligations and their disposition. Shared dependency acceptance is tracked in the [dependency register](../../dependency-map.json).

## 6. Evidence and reproduction

[Execution index](Results/README.md) · [Structured results](Results/results.json) · [Artifacts](Results/artifacts.json) · [Applicability](Results/applicability.json) · [Global checksum manifest](../../SHA256SUMS)

Use the registered test ID to locate the exact runner, configuration, source revision, original result and retained log.
