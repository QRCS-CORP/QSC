# Advanced Encryption Standard and associated modes

[Assurance overview](../../README.md) · [All individual executions and logs](Results/README.md) · [Structured results](Results/results.json) · [Claims](Results/claims.json) · [Coverage](Results/coverage.json) · [Artifacts](Results/artifacts.json) · [Applicability](Results/applicability.json)

QSC implements AES-128 and AES-256 block encryption and decryption, including scalar and hardware-accelerated processing. ECB establishes block equivalence; CBC includes direct-block and PKCS#7-padded interfaces; CTR exercises big- and little-endian counter progression; GCM combines counter encryption with GHASH authentication. HBA-256 is a distinct QSC authenticated construction supporting KMAC or HKDF/HMAC-SHA256. Standard AES and GCM behaviour is evaluated separately from QSC-specific HBA and CTR-LE reference contracts.

**Qualified workload:** AES-128/256 ECB, CBC block/padded, CTR-BE/LE, GCM; HBA-256 KMAC and HKDF/HMAC-SHA256; PKCS#7; scalar, AES-NI, VAES-256/512 and ARM AES.
**Tested source:** [`9f152147ba5cec62b443753dad9df3e1886da880`](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880)

## Implementation architecture and security objectives

Implementation: [aes.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/aes.c) and [aes.h](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/aes.h). Shared support: [memutils.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/memutils.c) and [intutils.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/intutils.c). The standard reference basis is FIPS 197; NIST SP 800-38A and SP 800-38D.

The reference workload establishes functional agreement within the tested input and state contracts. Sanitizer instrumentation records memory and undefined-behaviour observations. CBMC verifies bounded C-model properties for its explicit allocation, length and unwinding model; BINSEC examines relational control flow and memory addresses for its identified executable, entry points and runtime assumptions. Dudect measures timing differences between defined classes under the recorded public conditions. These disciplines establish complementary properties rather than interchangeable proofs.

## Qualification summary

All 21 jobs in the consolidated extended campaign completed successfully. The programme covers 11 compiler/backend profiles, eight timing profiles, alternate HBA CBMC and alternate HBA BINSEC. Publication review remains distinct from successful execution.

| Measurement | Recorded result |
|---|---:|
| Core functional groups per build | 14 |
| Extended functional groups per build | 16 |
| Extended compiler/backend jobs | 11/11 |
| Extended timing jobs | 8/8 |
| Core and extended unique verified CBMC target IDs | 8 |
| Core and extended unique verified BINSEC target IDs | 8 |
| Clang scalar fuzzing | 100,000 executions per HBA configuration |

The core scalar workload includes independent AES references and retained CEX HBA KMAC records. The extended generator compares both HBA configurations and extends message-length coverage through 8,192 bytes. It exercises counter advancement, cumulative HBA associated-data boundaries, truncated GCM tags, mode-specific roundtrips and negative authentication cases. GCC/Clang profiles use ASan and UBSan; the Windows MSVC profile uses ASan. Fuzz logs, corpus archives, exact compile arguments and reference generator logs are retained.

## Test methodology and acceptance criteria

| Discipline | Method and interpretation |
|---|---|
| Functional | Independent reference comparisons and valid/negative input contracts. Every registered named group must pass. |
| Sanitizers | Instrumented functional execution; acceptance requires the expected groups and no sanitizer diagnostics under that build. |
| Coverage | GCC gcov, exact selected-function or translation-unit scope and raw denominators. |
| Static analysis | GCC analyzer with tool controls where recorded; each diagnostic requires a technical disposition. |
| Timing | Dudect fixed-versus-random classes, recorded seeds, sample counts and detection threshold. Controls establish discrimination of a deliberately class-dependent workload. |
| CBMC | Bounded C-model properties, exact allocated buffers, arbitrary fixture bytes, public lengths and explicit unwinding obligations; positive and negative controls. |
| BINSEC | Relational verification over named binary entries and recorded initialized runtime model; exact binary hashes, scripts and logs retained. |
| Binary review | Compiled-code inventories and disassembly; extraction and semantic review are separate. |
| Fuzzing | Applicable bounded instrumented targets; report actual completed runs and duration, not merely requested count. |

## Quantified results and recorded verification settings

| Measure | Value |
|---|---:|
| Timing target/profile executions, excluding controls | 58 |
| Raw timing observations, excluding controls | 57,987,240 |
| Maximum absolute target t-statistic | 4.583 |
| CBMC verified target executions, excluding controls | 8 |
| Reported successful CBMC property-check outcomes (sum across verified target executions) | 96,464 |
| BINSEC target executions, excluding controls | 8 |

Property-check totals count outcomes in the retained target models; common assertions may occur in multiple models. They are not counts of distinct mathematical properties.

### Statistical timing protocol

Dudect used fixed zero versus deterministic pseudorandom; identical public length. Seed `0x243f6a8885a308d3`; 50,000 requested measurements per batch, up to 21 batches, 1 warm-up batch, detection threshold 10, 1 repetition per target. Actual class counts, target statistics, controls, recorded CPU and binary identities are in the linked result records. The target results establish no detected timing difference under these conditions.

### Formal verification configuration

- **BINSEC 0.11.3:** Selected scalar key expansion, block encryption/decryption, bulk bitslice, GCM/HBA encryption and padding inspection; symbolic fixture bytes with fixed public lengths and initialized non-RTM runtime and TLS model; distinct accepted entry-to-halt paths.
- **CBMC 6.8.0:** Fixed public valid lengths; arbitrary key and fixture bytes; selected key expansion, CTR/CBC, GCM, HBA, disposal and padding contracts; bounds, arithmetic and unwinding checks.
- **BINSEC 0.11.3:** Selected GCC scalar alternate HKDF/HMAC-SHA256 HBA encryption entry-to-halt, fixed public lengths and initialized non-RTM runtime/TLS model..

### Functional reference records and toolchains

The core reference logs report 6,198 reference-record executions across release and ASan/UBSan. The extended release and sanitizer logs report 206,118 reference-record executions across all 11 profiles and both HBA variants; the additional GCC scalar coverage runs report 9,369. These counts exclude named padding and boundary groups without a reported record count. Core and extended records overlap; this is an execution count, not a count of unique inputs.

| Compiler | Backend | Actual compiler version | Original result |
|---|---|---|---|
| clang | aesni | Ubuntu clang version 18.1.3 (1ubuntu1) | [JSON](Results/Primary/16470605681/results.json) |
| clang | arm | Ubuntu clang version 18.1.3 (1ubuntu1) | [JSON](Results/Primary/16468489045/results.json) |
| clang | scalar | Ubuntu clang version 18.1.3 (1ubuntu1) | [JSON](Results/Primary/16470905794/results.json) |
| clang | vaes256 | Ubuntu clang version 18.1.3 (1ubuntu1) | [JSON](Results/Primary/16470412725/results.json) |
| clang | vaes512 | Ubuntu clang version 18.1.3 (1ubuntu1) | [JSON](Results/Primary/16470532452/results.json) |
| gcc | aesni | gcc-14 (Ubuntu 14.2.0-4ubuntu2~24.04.1) 14.2.0 | [JSON](Results/Primary/16470058059/results.json) |
| gcc | arm | gcc-14 (Ubuntu 14.2.0-4ubuntu2~24.04.1) 14.2.0 | [JSON](Results/Primary/16470930716/results.json) |
| gcc | scalar | gcc-14 (Ubuntu 14.2.0-4ubuntu2~24.04.1) 14.2.0 | [JSON](Results/Primary/16470532694/results.json) |
| gcc | vaes256 | gcc-14 (Ubuntu 14.2.0-4ubuntu2~24.04.1) 14.2.0 | [JSON](Results/Primary/16470417786/results.json) |
| gcc | vaes512 | gcc-14 (Ubuntu 14.2.0-4ubuntu2~24.04.1) 14.2.0 | [JSON](Results/Primary/16470207995/results.json) |
| msvc | scalar | Microsoft (R) C/C++ Optimizing Compiler Version 19.44.35230 for x64 | [JSON](Results/Primary/16470495903/results.json) |

Core reference generation records Python cryptography 41.0.7 and OpenSSL 3.0.13. Extended reference generation records the deterministic seed `0x51534103b` and each profile’s actual reference-tool version. Compiler commands, exact macros, CPU selection guards and build-specific binaries are retained.

Core selected API coverage: 612/620 lines and 391/652 branches. The extended translation-unit coverage logs report 99.75% of 2,040 lines for KMAC and 99.75% of 2,038 lines for HKDF; branch outcomes taken at least once are 74.14% and 74.32% of 584 respectively. These translation-unit measurements have different denominators from the core selected-API report.


## Exact campaign profiles and reproduction

The original JSON records preserve compiler commands, source/assurance revision, tool versions, control outcomes and model constraints. The immutable workflow and configuration links identify the execution settings. Each test record contains the per-profile results and primary artifact identifiers.

| Workflow run | Recorded configuration | Original execution status | Result |
|---|---|---|---|
| 48461717546 | recorded toolchain / scalar  | executed_review_pending | [Original JSON](Results/Primary/16361454165/qsa-aes-analysis/results.json) |
| 48461717546 | gcc-14 (Ubuntu 14.2.0-4ubuntu2~24.04.1) 14.2.0 Copyright (C) 2024 Free Software Foundation, Inc. This is free software; see the source for copying conditions.  There is NO warranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.   / scalar  | pass | [Original JSON](Results/Primary/16361454165/qsa-aes-functional/results.json) |
| 48452823671 | recorded toolchain / scalar  | verified | [Original JSON](Results/Primary/16356908740/qsa-binsec/results.json) |
| 48452823546 | recorded toolchain / scalar  | screening_completed | [Original JSON](Results/Primary/16356253432/results.json) |
| 48461717451 | recorded toolchain / scalar  | selected_verified | [Original JSON](Results/Primary/16359959791/qsa-cbmc/results.json) |
| 48677226796 | recorded toolchain / scalar  | verified | [Original JSON](Results/Primary/16471050587/qsa-cbmc/results.json) |
| 48677226796 | gcc / arm  | executed_review_pending | [Original JSON](Results/Primary/16470930716/results.json) |
| 48677226796 | clang / scalar  | executed_review_pending | [Original JSON](Results/Primary/16470905794/results.json) |
| 48677226796 | gcc / vaes256 kmac | screening_completed | [Original JSON](Results/Primary/16470705615/results.json) |
| 48677226796 | clang / aesni  | executed_review_pending | [Original JSON](Results/Primary/16470605681/results.json) |
| 48677226796 | gcc / scalar  | executed_review_pending | [Original JSON](Results/Primary/16470532694/results.json) |
| 48677226796 | clang / vaes512  | executed_review_pending | [Original JSON](Results/Primary/16470532452/results.json) |
| 48677226796 | clang / vaes256 kmac | screening_completed | [Original JSON](Results/Primary/16470517414/results.json) |
| 48677226796 | msvc / scalar  | executed_review_pending | [Original JSON](Results/Primary/16470495903/results.json) |
| 48677226796 | gcc / vaes256  | executed_review_pending | [Original JSON](Results/Primary/16470417786/results.json) |
| 48677226796 | clang / vaes256  | executed_review_pending | [Original JSON](Results/Primary/16470412725/results.json) |
| 48677226796 | recorded toolchain / scalar  | verified | [Original JSON](Results/Primary/16470269261/qsa-binsec/results.json) |
| 48677226796 | gcc / vaes512  | executed_review_pending | [Original JSON](Results/Primary/16470207995/results.json) |
| 48677226796 | gcc / vaes512 kmac | screening_completed | [Original JSON](Results/Primary/16470097979/results.json) |
| 48677226796 | gcc / aesni  | executed_review_pending | [Original JSON](Results/Primary/16470058059/results.json) |
| 48677226796 | clang / vaes512 kmac | screening_completed | [Original JSON](Results/Primary/16469722621/results.json) |
| 48677226796 | gcc / scalar hkdf | screening_completed | [Original JSON](Results/Primary/16469638097/results.json) |
| 48677226796 | clang / aesni kmac | screening_completed | [Original JSON](Results/Primary/16469508535/results.json) |
| 48677226796 | clang / scalar hkdf | screening_completed | [Original JSON](Results/Primary/16469279471/results.json) |
| 48677226796 | gcc / aesni kmac | screening_completed | [Original JSON](Results/Primary/16469253759/results.json) |
| 48677226796 | clang / arm  | executed_review_pending | [Original JSON](Results/Primary/16468489045/results.json) |
| 48452823573 | recorded toolchain / scalar  | transcript_recovered | [Original JSON](Results/Primary/core-cbmc-transcript/extracted-summary.json) |

## Detailed verification results

Repeated profile executions are grouped by stable test ID below. Select any ID for every execution, measured value and exact primary evidence reference. The visible runner/settings/log link identifies one recorded execution. The [complete execution index](Results/README.md) provides direct links for every profile without requiring JSON parsing.

### FUNCTIONAL

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-AES-EXT-001](Results/Tests/QSC-AES-EXT-001.json) | HBA cumulative associated-data boundary | 46 | pass: 46 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/qualify.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/.github/workflows/assurance-aes-extended.yml) · [release-run.log](Results/Primary/16470930716/kmac/release-run.log) |
| [QSC-AES-EXT-002](Results/Tests/QSC-AES-EXT-002.json) | GCM truncated-tag boundary | 46 | pass: 46 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/qualify.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/.github/workflows/assurance-aes-extended.yml) · [release-run.log](Results/Primary/16470930716/kmac/release-run.log) |
| [QSC-AES-FUNC-001](Results/Tests/QSC-AES-FUNC-001.json) | AES-128 ecb independent reference | 48 | pass: 48 | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/profile.json) · [release-run.log](Results/Primary/16361454165/qsa-aes-functional/release-run.log) |
| [QSC-AES-FUNC-002](Results/Tests/QSC-AES-FUNC-002.json) | AES-128 cbcblock independent reference | 48 | pass: 48 | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/profile.json) · [release-run.log](Results/Primary/16361454165/qsa-aes-functional/release-run.log) |
| [QSC-AES-FUNC-003](Results/Tests/QSC-AES-FUNC-003.json) | AES-128 cbc independent reference | 48 | pass: 48 | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/profile.json) · [release-run.log](Results/Primary/16361454165/qsa-aes-functional/release-run.log) |
| [QSC-AES-FUNC-004](Results/Tests/QSC-AES-FUNC-004.json) | AES-128 ctrbe independent reference | 48 | pass: 48 | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/profile.json) · [release-run.log](Results/Primary/16361454165/qsa-aes-functional/release-run.log) |
| [QSC-AES-FUNC-005](Results/Tests/QSC-AES-FUNC-005.json) | AES-128 ctrle independent reference | 48 | pass: 48 | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/profile.json) · [release-run.log](Results/Primary/16361454165/qsa-aes-functional/release-run.log) |
| [QSC-AES-FUNC-006](Results/Tests/QSC-AES-FUNC-006.json) | AES-128 gcm independent reference | 48 | pass: 48 | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/profile.json) · [release-run.log](Results/Primary/16361454165/qsa-aes-functional/release-run.log) |
| [QSC-AES-FUNC-007](Results/Tests/QSC-AES-FUNC-007.json) | AES-256 ecb independent reference | 48 | pass: 48 | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/profile.json) · [release-run.log](Results/Primary/16361454165/qsa-aes-functional/release-run.log) |
| [QSC-AES-FUNC-008](Results/Tests/QSC-AES-FUNC-008.json) | AES-256 cbcblock independent reference | 48 | pass: 48 | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/profile.json) · [release-run.log](Results/Primary/16361454165/qsa-aes-functional/release-run.log) |
| [QSC-AES-FUNC-009](Results/Tests/QSC-AES-FUNC-009.json) | AES-256 cbc independent reference | 48 | pass: 48 | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/profile.json) · [release-run.log](Results/Primary/16361454165/qsa-aes-functional/release-run.log) |
| [QSC-AES-FUNC-010](Results/Tests/QSC-AES-FUNC-010.json) | AES-256 ctrbe independent reference | 48 | pass: 48 | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/profile.json) · [release-run.log](Results/Primary/16361454165/qsa-aes-functional/release-run.log) |
| [QSC-AES-FUNC-011](Results/Tests/QSC-AES-FUNC-011.json) | AES-256 ctrle independent reference | 48 | pass: 48 | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/profile.json) · [release-run.log](Results/Primary/16361454165/qsa-aes-functional/release-run.log) |
| [QSC-AES-FUNC-012](Results/Tests/QSC-AES-FUNC-012.json) | AES-256 gcm independent reference | 48 | pass: 48 | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/profile.json) · [release-run.log](Results/Primary/16361454165/qsa-aes-functional/release-run.log) |
| [QSC-AES-FUNC-013](Results/Tests/QSC-AES-FUNC-013.json) | HBA-256 CEX known-answer and authentication | 48 | pass: 48 | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/profile.json) · [release-run.log](Results/Primary/16361454165/qsa-aes-functional/release-run.log) |
| [QSC-AES-FUNC-014](Results/Tests/QSC-AES-FUNC-014.json) | PKCS#7 valid and invalid padding | 48 | pass: 48 | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/profile.json) · [release-run.log](Results/Primary/16361454165/qsa-aes-functional/release-run.log) |

### TIMING

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-AES-EXT-TIMING-001](Results/Tests/QSC-AES-EXT-TIMING-001.json) | AES128 key expansion and encrypt block | 6 | no_timing_difference_detected: 6; max absolute t=2.399 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/timing_extended.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Components/AES/timing.json) · [QSC-AES-EXT-TIMING-001.log](Results/Primary/16470705615/QSC-AES-EXT-TIMING-001.log) · [Trace archive](Results/Archives/16470705615.zip) |
| [QSC-AES-EXT-TIMING-002](Results/Tests/QSC-AES-EXT-TIMING-002.json) | AES256 key expansion and encrypt block | 6 | no_timing_difference_detected: 6; max absolute t=2.787 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/timing_extended.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Components/AES/timing.json) · [QSC-AES-EXT-TIMING-002.log](Results/Primary/16470705615/QSC-AES-EXT-TIMING-002.log) · [Trace archive](Results/Archives/16470705615.zip) |
| [QSC-AES-EXT-TIMING-003](Results/Tests/QSC-AES-EXT-TIMING-003.json) | AES256 key expansion and decrypt block | 6 | no_timing_difference_detected: 6; max absolute t=2.566 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/timing_extended.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Components/AES/timing.json) · [QSC-AES-EXT-TIMING-003.log](Results/Primary/16470705615/QSC-AES-EXT-TIMING-003.log) · [Trace archive](Results/Archives/16470705615.zip) |
| [QSC-AES-EXT-TIMING-004](Results/Tests/QSC-AES-EXT-TIMING-004.json) | AES256 four-block bitsliced encryption | 6 | no_timing_difference_detected: 6; max absolute t=2.812 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/timing_extended.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Components/AES/timing.json) · [QSC-AES-EXT-TIMING-004.log](Results/Primary/16470705615/QSC-AES-EXT-TIMING-004.log) · [Trace archive](Results/Archives/16470705615.zip) |
| [QSC-AES-EXT-TIMING-005](Results/Tests/QSC-AES-EXT-TIMING-005.json) | AES256 CTR-LE bulk and partial block | 6 | no_timing_difference_detected: 6; max absolute t=2.553 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/timing_extended.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Components/AES/timing.json) · [QSC-AES-EXT-TIMING-005.log](Results/Primary/16470705615/QSC-AES-EXT-TIMING-005.log) · [Trace archive](Results/Archives/16470705615.zip) |
| [QSC-AES-EXT-TIMING-006](Results/Tests/QSC-AES-EXT-TIMING-006.json) | AES256 CBC padded encryption | 6 | no_timing_difference_detected: 6; max absolute t=3.074 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/timing_extended.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Components/AES/timing.json) · [QSC-AES-EXT-TIMING-006.log](Results/Primary/16470705615/QSC-AES-EXT-TIMING-006.log) · [Trace archive](Results/Archives/16470705615.zip) |
| [QSC-AES-EXT-TIMING-007](Results/Tests/QSC-AES-EXT-TIMING-007.json) | AES256 GCM/GHASH encryption, 4097-byte public message | 6 | no_timing_difference_detected: 6; max absolute t=2.565 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/timing_extended.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Components/AES/timing.json) · [QSC-AES-EXT-TIMING-007.log](Results/Primary/16470705615/QSC-AES-EXT-TIMING-007.log) · [Trace archive](Results/Archives/16470705615.zip) |
| [QSC-AES-EXT-TIMING-008](Results/Tests/QSC-AES-EXT-TIMING-008.json) | HBA256 KMAC encryption | 8 | no_timing_difference_detected: 8; max absolute t=4.583 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/timing_extended.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Components/AES/timing.json) · [QSC-AES-EXT-TIMING-008.log](Results/Primary/16470705615/QSC-AES-EXT-TIMING-008.log) · [Trace archive](Results/Archives/16470705615.zip) |
| [QSC-AES-EXT-TIMING-CONTROL-001](Results/Tests/QSC-AES-EXT-TIMING-CONTROL-001.json) | Class-dependent workload | 8 | timing_difference_detected: 8; max absolute t=2183.855 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/timing_extended.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Components/AES/timing.json) · [QSC-AES-EXT-TIMING-CONTROL-001.log](Results/Primary/16470705615/QSC-AES-EXT-TIMING-CONTROL-001.log) · [Trace archive](Results/Archives/16470705615.zip) |
| [QSC-AES-EXT-TIMING-CONTROL-002](Results/Tests/QSC-AES-EXT-TIMING-CONTROL-002.json) | Fixed workload | 8 | no_timing_difference_detected: 8; max absolute t=2.203 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/timing_extended.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Components/AES/timing.json) · [QSC-AES-EXT-TIMING-CONTROL-002.log](Results/Primary/16470705615/QSC-AES-EXT-TIMING-CONTROL-002.log) · [Trace archive](Results/Archives/16470705615.zip) |
| [QSC-AES-TIMING-001](Results/Tests/QSC-AES-TIMING-001.json) | AES128 key expansion and encrypt block | 1 | no_timing_difference_detected: 1; max absolute t=2.124 | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/timing.json) · [QSC-AES-TIMING-001.log](Results/Primary/16356253432/QSC-AES-TIMING-001.log) · [Trace archive](Results/Archives/16356253432.zip) |
| [QSC-AES-TIMING-002](Results/Tests/QSC-AES-TIMING-002.json) | AES256 key expansion and encrypt block | 1 | no_timing_difference_detected: 1; max absolute t=2.293 | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/timing.json) · [QSC-AES-TIMING-002.log](Results/Primary/16356253432/QSC-AES-TIMING-002.log) · [Trace archive](Results/Archives/16356253432.zip) |
| [QSC-AES-TIMING-003](Results/Tests/QSC-AES-TIMING-003.json) | AES256 key expansion and decrypt block | 1 | no_timing_difference_detected: 1; max absolute t=2.594 | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/timing.json) · [QSC-AES-TIMING-003.log](Results/Primary/16356253432/QSC-AES-TIMING-003.log) · [Trace archive](Results/Archives/16356253432.zip) |
| [QSC-AES-TIMING-004](Results/Tests/QSC-AES-TIMING-004.json) | AES256 four-block bitsliced encryption | 1 | no_timing_difference_detected: 1; max absolute t=3.005 | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/timing.json) · [QSC-AES-TIMING-004.log](Results/Primary/16356253432/QSC-AES-TIMING-004.log) · [Trace archive](Results/Archives/16356253432.zip) |
| [QSC-AES-TIMING-005](Results/Tests/QSC-AES-TIMING-005.json) | AES256 CTR-LE bulk and partial block | 1 | no_timing_difference_detected: 1; max absolute t=2.932 | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/timing.json) · [QSC-AES-TIMING-005.log](Results/Primary/16356253432/QSC-AES-TIMING-005.log) · [Trace archive](Results/Archives/16356253432.zip) |
| [QSC-AES-TIMING-006](Results/Tests/QSC-AES-TIMING-006.json) | AES256 CBC padded encryption | 1 | no_timing_difference_detected: 1; max absolute t=2.215 | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/timing.json) · [QSC-AES-TIMING-006.log](Results/Primary/16356253432/QSC-AES-TIMING-006.log) · [Trace archive](Results/Archives/16356253432.zip) |
| [QSC-AES-TIMING-007](Results/Tests/QSC-AES-TIMING-007.json) | AES256 GCM encryption and GHASH | 1 | no_timing_difference_detected: 1; max absolute t=2.651 | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/timing.json) · [QSC-AES-TIMING-007.log](Results/Primary/16356253432/QSC-AES-TIMING-007.log) · [Trace archive](Results/Archives/16356253432.zip) |
| [QSC-AES-TIMING-008](Results/Tests/QSC-AES-TIMING-008.json) | HBA256 KMAC-mode encryption | 1 | no_timing_difference_detected: 1; max absolute t=2.143 | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/timing.json) · [QSC-AES-TIMING-008.log](Results/Primary/16356253432/QSC-AES-TIMING-008.log) · [Trace archive](Results/Archives/16356253432.zip) |
| [QSC-AES-TIMING-CONTROL-001](Results/Tests/QSC-AES-TIMING-CONTROL-001.json) | Class-dependent workload | 1 | timing_difference_detected: 1; max absolute t=2114.642 | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/timing.json) · [QSC-AES-TIMING-CONTROL-001.log](Results/Primary/16356253432/QSC-AES-TIMING-CONTROL-001.log) · [Trace archive](Results/Archives/16356253432.zip) |
| [QSC-AES-TIMING-CONTROL-002](Results/Tests/QSC-AES-TIMING-CONTROL-002.json) | Fixed workload | 1 | no_timing_difference_detected: 1; max absolute t=1.810 | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/timing.json) · [QSC-AES-TIMING-CONTROL-002.log](Results/Primary/16356253432/QSC-AES-TIMING-CONTROL-002.log) · [Trace archive](Results/Archives/16356253432.zip) |

### CBMC

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-AES-CBMC-001](Results/Tests/QSC-AES-CBMC-001.json) | qsa_cbmc_enc128 | 1 | verified: 1; 12412 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/formal.json) · [job.log](Results/Primary/core-cbmc-transcript/job.log) |
| [QSC-AES-CBMC-002](Results/Tests/QSC-AES-CBMC-002.json) | qsa_cbmc_enc256 | 1 | verified: 1; 12412 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/formal.json) · [job.log](Results/Primary/core-cbmc-transcript/job.log) |
| [QSC-AES-CBMC-003](Results/Tests/QSC-AES-CBMC-003.json) | qsa_cbmc_ctr256 | 1 | verified: 1; 12412 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/formal.json) · [QSC-AES-CBMC-003.log](Results/Primary/16359959791/qsa-cbmc/QSC-AES-CBMC-003.log) |
| [QSC-AES-CBMC-004](Results/Tests/QSC-AES-CBMC-004.json) | qsa_cbmc_cbc256 | 1 | verified: 1; 12412 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/formal.json) · [job.log](Results/Primary/core-cbmc-transcript/job.log) |
| [QSC-AES-CBMC-005](Results/Tests/QSC-AES-CBMC-005.json) | qsa_cbmc_gcm256 | 1 | verified: 1; 12412 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/formal.json) · [job.log](Results/Primary/core-cbmc-transcript/job.log) |
| [QSC-AES-CBMC-006](Results/Tests/QSC-AES-CBMC-006.json) | qsa_cbmc_hba256 | 1 | verified: 1; 12412 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/formal.json) · [job.log](Results/Primary/core-cbmc-transcript/job.log) |
| [QSC-AES-CBMC-007](Results/Tests/QSC-AES-CBMC-007.json) | qsa_cbmc_padding | 1 | verified: 1; 12189 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/formal.json) · [job.log](Results/Primary/core-cbmc-transcript/job.log) |
| [QSC-AES-CBMC-CONTROL-001](Results/Tests/QSC-AES-CBMC-CONTROL-001.json) | qsa_cbmc_positive | 2 | control_qualified: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/formal.json) · [QSC-AES-CBMC-CONTROL-001.log](Results/Primary/16359959791/qsa-cbmc/QSC-AES-CBMC-CONTROL-001.log) |
| [QSC-AES-CBMC-CONTROL-002](Results/Tests/QSC-AES-CBMC-CONTROL-002.json) | qsa_cbmc_negative | 2 | control_qualified: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/formal.json) · [QSC-AES-CBMC-CONTROL-002.log](Results/Primary/16359959791/qsa-cbmc/QSC-AES-CBMC-CONTROL-002.log) |
| [QSC-AES-EXT-CBMC-006](Results/Tests/QSC-AES-EXT-CBMC-006.json) | qsa_cbmc_hba256 | 1 | verified: 1; 9803 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/cbmc_retry.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/cbmc_retry.json) · [QSC-AES-EXT-CBMC-006.log](Results/Primary/16471050587/qsa-cbmc/QSC-AES-EXT-CBMC-006.log) |
| [QSC-AES-EXT-CBMC-CONTROL-001](Results/Tests/QSC-AES-EXT-CBMC-CONTROL-001.json) | qsa_cbmc_positive | 1 | control_qualified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/cbmc_retry.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/cbmc_retry.json) · [QSC-AES-EXT-CBMC-CONTROL-001.log](Results/Primary/16471050587/qsa-cbmc/QSC-AES-EXT-CBMC-CONTROL-001.log) |
| [QSC-AES-EXT-CBMC-CONTROL-002](Results/Tests/QSC-AES-EXT-CBMC-CONTROL-002.json) | qsa_cbmc_negative | 1 | control_qualified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/cbmc_retry.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/cbmc_retry.json) · [QSC-AES-EXT-CBMC-CONTROL-002.log](Results/Primary/16471050587/qsa-cbmc/QSC-AES-EXT-CBMC-CONTROL-002.log) |

### BINSEC

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-AES-CT-001](Results/Tests/QSC-AES-CT-001.json) | qsa_ct_enc128 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/formal.json) · [QSC-AES-CT-001.log](Results/Primary/16356908740/qsa-binsec/QSC-AES-CT-001.log) |
| [QSC-AES-CT-002](Results/Tests/QSC-AES-CT-002.json) | qsa_ct_enc256 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/formal.json) · [QSC-AES-CT-002.log](Results/Primary/16356908740/qsa-binsec/QSC-AES-CT-002.log) |
| [QSC-AES-CT-003](Results/Tests/QSC-AES-CT-003.json) | qsa_ct_dec256 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/formal.json) · [QSC-AES-CT-003.log](Results/Primary/16356908740/qsa-binsec/QSC-AES-CT-003.log) |
| [QSC-AES-CT-004](Results/Tests/QSC-AES-CT-004.json) | qsa_ct_bulk256 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/formal.json) · [QSC-AES-CT-004.log](Results/Primary/16356908740/qsa-binsec/QSC-AES-CT-004.log) |
| [QSC-AES-CT-005](Results/Tests/QSC-AES-CT-005.json) | qsa_ct_gcm256 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/formal.json) · [QSC-AES-CT-005.log](Results/Primary/16356908740/qsa-binsec/QSC-AES-CT-005.log) |
| [QSC-AES-CT-006](Results/Tests/QSC-AES-CT-006.json) | qsa_ct_hba256 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/formal.json) · [QSC-AES-CT-006.log](Results/Primary/16356908740/qsa-binsec/QSC-AES-CT-006.log) |
| [QSC-AES-CT-007](Results/Tests/QSC-AES-CT-007.json) | qsa_ct_padding | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/formal.json) · [QSC-AES-CT-007.log](Results/Primary/16356908740/qsa-binsec/QSC-AES-CT-007.log) |
| [QSC-AES-CT-CONTROL-001](Results/Tests/QSC-AES-CT-CONTROL-001.json) | qsa_ct_positive | 1 | control_qualified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/formal.json) · [QSC-AES-CT-CONTROL-001.log](Results/Primary/16356908740/qsa-binsec/QSC-AES-CT-CONTROL-001.log) |
| [QSC-AES-CT-CONTROL-002](Results/Tests/QSC-AES-CT-CONTROL-002.json) | qsa_ct_negative | 1 | control_qualified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/07312b8e481356c3232349b3548f0f115d3c03b9/Assurance/Components/AES/formal.json) · [QSC-AES-CT-CONTROL-002.log](Results/Primary/16356908740/qsa-binsec/QSC-AES-CT-CONTROL-002.log) |
| [QSC-AES-EXT-CT-006](Results/Tests/QSC-AES-EXT-CT-006.json) | qsa_ct_hba256 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/formal_extended.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/formal_hkdf.json) · [QSC-AES-EXT-CT-006.log](Results/Primary/16470269261/qsa-binsec/QSC-AES-EXT-CT-006.log) |
| [QSC-AES-EXT-CT-CONTROL-001](Results/Tests/QSC-AES-EXT-CT-CONTROL-001.json) | qsa_ct_positive | 1 | control_qualified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/formal_extended.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/formal_hkdf.json) · [QSC-AES-EXT-CT-CONTROL-001.log](Results/Primary/16470269261/qsa-binsec/QSC-AES-EXT-CT-CONTROL-001.log) |
| [QSC-AES-EXT-CT-CONTROL-002](Results/Tests/QSC-AES-EXT-CT-CONTROL-002.json) | qsa_ct_negative | 1 | control_qualified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/formal_extended.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/formal_hkdf.json) · [QSC-AES-EXT-CT-CONTROL-002.log](Results/Primary/16470269261/qsa-binsec/QSC-AES-EXT-CT-CONTROL-002.log) |

### STATIC

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSA-03B-STATIC](Results/Tests/QSA-03B-STATIC.json) | static qualification | 2 | review_required: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/qualify.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/.github/workflows/assurance-aes-extended.yml) · [static-analysis.log](Results/Primary/16470532694/kmac/static-analysis.log) |
| [QSC-AES-STATIC-001](Results/Tests/QSC-AES-STATIC-001.json) | static qualification | 1 | review_required: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/gcc_analysis.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/analysis.json) · [static-aes.log](Results/Primary/16361454165/qsa-aes-analysis/static-aes.log) |

### COVERAGE

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSA-03B-COVERAGE](Results/Tests/QSA-03B-COVERAGE.json) | coverage qualification | 2 | executed: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/qualify.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/.github/workflows/assurance-aes-extended.yml) · [coverage-report.log](Results/Primary/16470532694/kmac/coverage-report.log) |
| [QSC-AES-COV-001](Results/Tests/QSC-AES-COV-001.json) | coverage qualification | 1 | executed: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/gcc_analysis.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/analysis.json) · [coverage-run.log](Results/Primary/16361454165/qsa-aes-analysis/coverage-run.log) |

### BINARY

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSA-03B-BINARY](Results/Tests/QSA-03B-BINARY.json) | binary qualification | 22 | disassembly_retained_review_pending: 22 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/qualify.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/.github/workflows/assurance-aes-extended.yml) · [release-disassembly.log](Results/Primary/16470930716/kmac/release-disassembly.log) |
| [QSC-AES-BINARY-001](Results/Tests/QSC-AES-BINARY-001.json) | binary qualification | 1 | extracted_review_pending: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Common/Runners/gcc_analysis.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/546e9f2d2658971080135ae85891d9578f223acf/Assurance/Components/AES/analysis.json) · [binary-qsc_aes_initialize.log](Results/Primary/16361454165/qsa-aes-analysis/binary-qsc_aes_initialize.log) |

### FUZZ

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSA-03B-FUZZ](Results/Tests/QSA-03B-FUZZ.json) | fuzz qualification | 2 | completed_bounded_campaign: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/Assurance/Extensions/AES/qualify.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/8fd43e166cb4a6ff32d53c8c39f008cb73429c40/.github/workflows/assurance-aes-extended.yml) · [fuzz.log](Results/Primary/16470905794/kmac/fuzz.log) |

## Coverage and machine-code analysis

The [coverage register](Results/coverage.json) preserves raw denominators, selected-function records, individual unexecuted lines and branch results where available. Overlapping coverage is not summed. The original result files and binary inventories are linked from the [analysis disposition](Analysis/README.md). Formal verification applies to the actual tested executable or C-model, not automatically to a different compiler or accelerated implementation.

## Design evidence and inheritance

The standardized design reference is FIPS 197; NIST SP 800-38A and SP 800-38D. The implementation evidence and underlying construction security are distinct; the present package does not assert a new mathematical proof. QSC-specific extensions and original constructions have separate reference contracts. The [dependency register](../../dependency-map.json) records the conditions for inheritance of common permutation, hash and utility evidence.

## Reproduction and evidence integrity

Start with a test ID, inspect the recorded tool settings and command arguments, and use the immutable source and assurance revisions. Retrieve the exact original archive and member paths from [artifacts.json](Results/artifacts.json). The delivered evidence is independent of GitHub Actions retention when all three archives are merged. The global [SHA-256 manifest](../../SHA256SUMS) covers the complete delivered package.

## Publication disposition

Six original core CBMC targets have retained CI transcript results but no recovered per-target solver artifact. The corrected CTR result has its original artifact.
GCC uninitialized round-key diagnostic at aes.c:2905 remains open.
Semantic machine-code review and current-release source/header/build dependency reconciliation remain outstanding.

[Return to assurance overview](../../README.md)
