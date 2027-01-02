# cSHAKE customizable extendable-output functions — qualification and assurance evidence

cSHAKE lets an application attach a function name and customization string to a SHAKE-based operation. Both inputs help determine which output the caller receives.

The tests varied the message and customization inputs, then compared output bytes with the reference. All 369 hosted group executions passed. These cases form the cSHAKE portion of the shared Keccak campaign. Match the recorded inputs and profile when using the comparisons.

[Methods, results and conclusion](../../../Assurance-Reports/Components/CSHAKE.md) · [Qualification decision](../../qualification-status.json#L188)

[Assurance overview](../../README.md) · [Results and direct evidence](Results/README.md) · [Structured results](Results/results.json) · [Supplemental qualification](Results/supplemental-qualification.json) · [Claims](Results/claims.json) · [Coverage](Results/coverage.json) · [Artifacts](Results/artifacts.json) · [Applicability](Results/applicability.json)

[Consolidated acceptance register](../Keccak/Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json) · [Original archive index](../Keccak/Results/Supplemental/archive-index.json) · [Shared supplemental evidence](../Keccak/Results/Supplemental/README.md) · [Analysis](Analysis/README.md)

**Disposition:** Accepted for the evaluated construction and platform configuration scope. **Hosted qualification: 369/369 named group executions passed across eighteen profiles.**

## Qualification summary

cSHAKE customizable extendable-output functions: Core qualification accepted; historical scalar and current native evidence. Evaluated scope: cSHAKE128, cSHAKE256, cSHAKE512 extension.

## 1. Technology and implementation

cSHAKE128 and cSHAKE256 (SP 800-185); QSC cSHAKE512 extension. Message, function-name and customization-domain reference correspondence, byte-oriented framing, continuation and documented direct-state update. No parallel cSHAKE export is claimed.

The historical scalar campaign is pinned to [`9f152147ba5cec62b443753dad9df3e1886da880`](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880). Hosted core execution is pinned to [`867b83da22e208113b409a0ec67adbc2f5f97fdf`](https://github.com/QRCS-CORP/QSC/commit/867b83da22e208113b409a0ec67adbc2f5f97fdf), Source tree `531d76a3e833d86118f33921566a02800de1e86b`. The ten relevant implementation, dependency and configuration blobs were reconciled as identical. Standard constructions and QSC extensions have separate reference applicability. Acceptance covers the tested byte-oriented interface and standard 24-round permutation.

### Implementation architecture and security objectives

Implementation: [sha3.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/sha3.c) and [sha3.h](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/sha3.h). Shared support: [memutils.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/memutils.c) and [intutils.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/intutils.c). The standard reference basis is NIST SP 800-185.

The reference workload establishes functional agreement within the tested input and state contracts. Sanitizer instrumentation records memory and undefined-behaviour observations. CBMC verifies bounded C-model properties for its explicit allocation, length and unwinding model; BINSEC examines relational control flow and memory addresses for its identified executable, entry points and runtime assumptions. Dudect measures timing differences between defined classes under the recorded public conditions. These disciplines establish complementary properties rather than interchangeable proofs.

## 2. Test methodology and acceptance criteria

### Historical test methodology and acceptance criteria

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
| Fuzzing | Applicable bounded instrumented targets; Record completed runs and actual duration. |

### Historical quantified results and recorded verification settings

| Measure | Value |
|---|---:|
| Timing target/profile executions, excluding controls | 6 |
| Raw timing observations, excluding controls | 5,998,680 |
| Maximum absolute target t-statistic | 3.731 |
| CBMC verified target executions, excluding controls | 6 |
| Reported successful CBMC property-check outcomes (sum across verified target executions) | 30,066 |
| BINSEC target executions, excluding controls | 6 |

Property-check totals count outcomes in the retained target models; common assertions may occur in multiple models. They are not counts of distinct mathematical properties.

#### Statistical timing protocol

Dudect used fixed zero versus deterministic pseudorandom; identical public length. Seed `0x243f6a8885a308d3`; 50,000 requested measurements per batch, up to 21 batches, 1 warm-up batch, detection threshold 10, 1 repetition per target. Actual class counts, target statistics, controls, recorded CPU and binary identities are in the linked result records. The target results establish no detected timing difference under these conditions.

#### Formal verification configuration

- **CBMC 6.8.0:** CBMC exact allocated input/output buffers, arbitrary message, name, customization and update bytes at fixed public lengths; six cSHAKE and prefix/update targets; bytepad position and cleared-buffer checks, direct-state position contracts; bounds, pointer, signed arithmetic, shift and unwinding assertions.
- **BINSEC 0.11.3:** Dedicated GCC scalar executable, actual initialized static glibc dispatch and public runtime scalars, disjoint TLS and shared public stack guard, SysV direction flag clear; symbolic 392-byte field buffer, fixed public lengths and addresses; six cSHAKE operation paths including exact-rate bytepad and direct-state update; complete relational exploration required for each selected target; RTM disabled in native glibc feature selection; captured dispatch targets checked for transactional-memory variants before verification.

GCC 14.2.0 Linux x86-64 scalar is the original accepted configuration. CBMC and BINSEC tool versions and exact command lines are linked from every target record. The shared analyzer disposition is available in the [SHA-3 analysis register](../SHA3/Analysis/README.md).

## 3. Execution environment

The ten accepted core profiles comprise Linux GCC and Clang x86-64 AVX2/AVX512, Linux Clang x86-64 baseline, Linux GCC and Clang ARM64 NEON, and Windows MSVC x86-64 baseline/AVX2/AVX512. Historical GCC 14.2 scalar evidence is retained. Linux uses ASan/UBSan with leak detection; MSVC uses ASan. GCC native coverage is reported separately by compiled inventory. All ten accepted profiles independently regenerated the 16 historical reference fixtures (160 shared fixture digest verifications). Effective compiler and ISA flags, backend evidence, CPU feature checks, exact binary hashes, sanitizer settings and group IDs are recorded in [the component supplemental register](Results/supplemental-qualification.json). GCC 14.2.0, Clang 18.1.3 and MSVC 19.52.37032 were observed. Release and instrumented executions require all expected groups to pass. Recorded historical timing controls are separate synthetic workloads used to confirm measurement sensitivity.

## 4. Results by discipline

### Current core profiles

The [core campaign](https://github.com/QRCS-CORP/QSC/actions/runs/50665139699) comprises ten profiles and 23 profile/mode combinations. The [platform qualification](../Keccak/Results/Supplemental/PlatformQualification.md) adds eight profiles and 18 profile/mode combinations: 162/162 additional named group executions for this component. The combined hosted total is 369/369.

| Core profile | Release | Sanitizer | Coverage | Total | Accepted attempt / artifact |
|---|---:|---:|---:|---:|---|
| linux-aarch64-clang-neon | 9 | 9 | — | 18/18 | 1 · [17381659299](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-aarch64-clang-neon-50665139699-1.zip) |
| linux-aarch64-gcc-neon | 9 | 9 | 9 | 27/27 | 1 · [17381737984](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-aarch64-gcc-neon-50665139699-1.zip) |
| linux-x86_64-clang-avx2 | 9 | 9 | — | 18/18 | 1 · [17381743008](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-avx2-50665139699-1.zip) |
| linux-x86_64-clang-avx512 | 9 | 9 | — | 18/18 | 2 · [17384327903](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-avx512-50665139699-2.zip) |
| linux-x86_64-clang-baseline | 9 | 9 | — | 18/18 | 1 · [17381981614](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-baseline-50665139699-1.zip) |
| linux-x86_64-gcc-avx2 | 9 | 9 | 9 | 27/27 | 1 · [17381364182](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-gcc-avx2-50665139699-1.zip) |
| linux-x86_64-gcc-avx512 | 9 | 9 | 9 | 27/27 | 1 · [17381099247](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-gcc-avx512-50665139699-1.zip) |
| windows-x86_64-msvc-avx2 | 9 | 9 | — | 18/18 | 1 · [17381542957](../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-avx2-50665139699-1.zip) |
| windows-x86_64-msvc-avx512 | 9 | 9 | — | 18/18 | 3 · [17383943887](../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-avx512-50665139699-3.zip) |
| windows-x86_64-msvc-baseline | 9 | 9 | — | 18/18 | 1 · [17380759967](../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-baseline-50665139699-1.zip) |
| **Total** | **90** | **90** | **27** | **207/207** | **10 profiles** |

### Historical scalar campaign

The historical QSA-01E records preserve 35 stable test IDs, 44 indexed executions and 18,228 registered deterministic subcases. 9 named functional groups per build were executed in the two historical release/sanitizer builds. The subcases are registered matrix counts rather than individually logged group outcomes. Historical and supplemental quantities are separate.

| Measurement | Recorded result |
|---|---:|
| Named functional groups per build | 9 |
| Case executions across two builds | 18,228 |
| Selected functions | 8/8 |
| Selected lines | 132/132 |
| Raw branches | 119/174 |
| Timing targets | 6 |
| CBMC targets | 6 |
| BINSEC targets | 6 |

The historical 6 measured timing targets, 6 bounded CBMC targets (30,066 successful property-check outcomes) and 6 scoped BINSEC relational targets are retained within their recorded models and environments.

### Historical campaign profiles and reproduction

The original JSON records preserve compiler commands, source/assurance revision, tool versions, control outcomes and model constraints. The immutable workflow and configuration links identify the execution settings. Each test record contains the per-profile results and primary artifact identifiers.

| Workflow run | Recorded configuration | Original execution status | Result |
|---|---|---|---|
| 48238516033 | recorded toolchain / scalar  | executed_review_pending | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/primary/qsa-cshake-analysis/results.json) |
| 48238516033 | gcc-14 (Ubuntu 14.2.0-4ubuntu2~24.04.1) 14.2.0 Copyright (C) 2024 Free Software Foundation, Inc. This is free software; see the source for copying conditions.  There is NO warranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.   / scalar  | pass | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/primary/qsa-cshake-functional/results.json) |
| 48245814717 | recorded toolchain / scalar  | screening_completed | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/timing/results.json) |
| 48245814801 | recorded toolchain / scalar  | verified | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/cbmc/qsa-cbmc/results.json) |
| 48390004826 | recorded toolchain / scalar  | verified | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/binsec/qsa-binsec/results.json) |

### Historical detailed verification results

Repeated profile executions are grouped by stable test ID below. Select any ID for every execution, measured value and exact primary evidence reference. The visible runner/settings/log link identifies one recorded execution. The [complete execution index](Results/README.md) provides direct links for every profile without requiring JSON parsing.

### FUNCTIONAL

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-CSHAKE-FUNC-001](Results/Tests/QSC-CSHAKE-FUNC-001.json) | cSHAKE128 one-shot message/domain/output matrix | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Components/CSHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/primary/qsa-cshake-functional/release-run.log) |
| [QSC-CSHAKE-FUNC-002](Results/Tests/QSC-CSHAKE-FUNC-002.json) | cSHAKE128 block continuation | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Components/CSHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/primary/qsa-cshake-functional/release-run.log) |
| [QSC-CSHAKE-FUNC-003](Results/Tests/QSC-CSHAKE-FUNC-003.json) | cSHAKE128 direct-state update | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Components/CSHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/primary/qsa-cshake-functional/release-run.log) |
| [QSC-CSHAKE-FUNC-004](Results/Tests/QSC-CSHAKE-FUNC-004.json) | cSHAKE256 one-shot message/domain/output matrix | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Components/CSHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/primary/qsa-cshake-functional/release-run.log) |
| [QSC-CSHAKE-FUNC-005](Results/Tests/QSC-CSHAKE-FUNC-005.json) | cSHAKE256 block continuation | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Components/CSHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/primary/qsa-cshake-functional/release-run.log) |
| [QSC-CSHAKE-FUNC-006](Results/Tests/QSC-CSHAKE-FUNC-006.json) | cSHAKE256 direct-state update | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Components/CSHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/primary/qsa-cshake-functional/release-run.log) |
| [QSC-CSHAKE-FUNC-007](Results/Tests/QSC-CSHAKE-FUNC-007.json) | cSHAKE512 one-shot message/domain/output matrix | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Components/CSHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/primary/qsa-cshake-functional/release-run.log) |
| [QSC-CSHAKE-FUNC-008](Results/Tests/QSC-CSHAKE-FUNC-008.json) | cSHAKE512 block continuation | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Components/CSHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/primary/qsa-cshake-functional/release-run.log) |
| [QSC-CSHAKE-FUNC-009](Results/Tests/QSC-CSHAKE-FUNC-009.json) | cSHAKE512 direct-state update | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Components/CSHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/primary/qsa-cshake-functional/release-run.log) |

### TIMING

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-CSHAKE-TIMING-001](Results/Tests/QSC-CSHAKE-TIMING-001.json) | cSHAKE128 customized short | 1 | no_timing_difference_detected: 1; max absolute t=2.004 | [Runner](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Components/CSHAKE/timing.json) · [QSC-CSHAKE-TIMING-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/timing/QSC-CSHAKE-TIMING-001.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/timing/QSC-CSHAKE-TIMING-001.bin) |
| [QSC-CSHAKE-TIMING-002](Results/Tests/QSC-CSHAKE-TIMING-002.json) | cSHAKE256 customized short | 1 | no_timing_difference_detected: 1; max absolute t=1.861 | [Runner](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Components/CSHAKE/timing.json) · [QSC-CSHAKE-TIMING-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/timing/QSC-CSHAKE-TIMING-002.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/timing/QSC-CSHAKE-TIMING-002.bin) |
| [QSC-CSHAKE-TIMING-003](Results/Tests/QSC-CSHAKE-TIMING-003.json) | cSHAKE512 customized short | 1 | no_timing_difference_detected: 1; max absolute t=2.468 | [Runner](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Components/CSHAKE/timing.json) · [QSC-CSHAKE-TIMING-003.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/timing/QSC-CSHAKE-TIMING-003.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/timing/QSC-CSHAKE-TIMING-003.bin) |
| [QSC-CSHAKE-TIMING-004](Results/Tests/QSC-CSHAKE-TIMING-004.json) | cSHAKE256 multi-block with exact bytepad prefix | 1 | no_timing_difference_detected: 1; max absolute t=3.731 | [Runner](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Components/CSHAKE/timing.json) · [QSC-CSHAKE-TIMING-004.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/timing/QSC-CSHAKE-TIMING-004.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/timing/QSC-CSHAKE-TIMING-004.bin) |
| [QSC-CSHAKE-TIMING-005](Results/Tests/QSC-CSHAKE-TIMING-005.json) | cSHAKE256 exact-rate customization prefix | 1 | no_timing_difference_detected: 1; max absolute t=2.578 | [Runner](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Components/CSHAKE/timing.json) · [QSC-CSHAKE-TIMING-005.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/timing/QSC-CSHAKE-TIMING-005.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/timing/QSC-CSHAKE-TIMING-005.bin) |
| [QSC-CSHAKE-TIMING-006](Results/Tests/QSC-CSHAKE-TIMING-006.json) | cSHAKE256 direct-state full-plus-partial update | 1 | no_timing_difference_detected: 1; max absolute t=1.482 | [Runner](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Components/CSHAKE/timing.json) · [QSC-CSHAKE-TIMING-006.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/timing/QSC-CSHAKE-TIMING-006.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/timing/QSC-CSHAKE-TIMING-006.bin) |
| [QSC-CSHAKE-TIMING-CONTROL-001](Results/Tests/QSC-CSHAKE-TIMING-CONTROL-001.json) | Class-dependent workload | 1 | timing_difference_detected: 1; max absolute t=2221.856 | [Runner](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Components/CSHAKE/timing.json) · [QSC-CSHAKE-TIMING-CONTROL-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/timing/QSC-CSHAKE-TIMING-CONTROL-001.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/timing/QSC-CSHAKE-TIMING-CONTROL-001.bin) |
| [QSC-CSHAKE-TIMING-CONTROL-002](Results/Tests/QSC-CSHAKE-TIMING-CONTROL-002.json) | Fixed workload | 1 | no_timing_difference_detected: 1; max absolute t=1.099 | [Runner](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Components/CSHAKE/timing.json) · [QSC-CSHAKE-TIMING-CONTROL-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/timing/QSC-CSHAKE-TIMING-CONTROL-002.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/timing/QSC-CSHAKE-TIMING-CONTROL-002.bin) |

### CBMC

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-CSHAKE-CBMC-001](Results/Tests/QSC-CSHAKE-CBMC-001.json) | qsa_cbmc_short128 | 1 | verified: 1; 5011 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Components/CSHAKE/formal.json) · [QSC-CSHAKE-CBMC-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/cbmc/qsa-cbmc/QSC-CSHAKE-CBMC-001.log) |
| [QSC-CSHAKE-CBMC-002](Results/Tests/QSC-CSHAKE-CBMC-002.json) | qsa_cbmc_short256 | 1 | verified: 1; 5011 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Components/CSHAKE/formal.json) · [QSC-CSHAKE-CBMC-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/cbmc/qsa-cbmc/QSC-CSHAKE-CBMC-002.log) |
| [QSC-CSHAKE-CBMC-003](Results/Tests/QSC-CSHAKE-CBMC-003.json) | qsa_cbmc_short512 | 1 | verified: 1; 5011 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Components/CSHAKE/formal.json) · [QSC-CSHAKE-CBMC-003.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/cbmc/qsa-cbmc/QSC-CSHAKE-CBMC-003.log) |
| [QSC-CSHAKE-CBMC-004](Results/Tests/QSC-CSHAKE-CBMC-004.json) | qsa_cbmc_long256 | 1 | verified: 1; 5011 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Components/CSHAKE/formal.json) · [QSC-CSHAKE-CBMC-004.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/cbmc/qsa-cbmc/QSC-CSHAKE-CBMC-004.log) |
| [QSC-CSHAKE-CBMC-005](Results/Tests/QSC-CSHAKE-CBMC-005.json) | qsa_cbmc_prefix256 | 1 | verified: 1; 5011 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Components/CSHAKE/formal.json) · [QSC-CSHAKE-CBMC-005.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/cbmc/qsa-cbmc/QSC-CSHAKE-CBMC-005.log) |
| [QSC-CSHAKE-CBMC-006](Results/Tests/QSC-CSHAKE-CBMC-006.json) | qsa_cbmc_update256 | 1 | verified: 1; 5011 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Components/CSHAKE/formal.json) · [QSC-CSHAKE-CBMC-006.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/cbmc/qsa-cbmc/QSC-CSHAKE-CBMC-006.log) |
| [QSC-CSHAKE-CBMC-CONTROL-001](Results/Tests/QSC-CSHAKE-CBMC-CONTROL-001.json) | qsa_cbmc_positive | 1 | control_qualified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Components/CSHAKE/formal.json) · [QSC-CSHAKE-CBMC-CONTROL-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/cbmc/qsa-cbmc/QSC-CSHAKE-CBMC-CONTROL-001.log) |
| [QSC-CSHAKE-CBMC-CONTROL-002](Results/Tests/QSC-CSHAKE-CBMC-CONTROL-002.json) | qsa_cbmc_negative | 1 | control_qualified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/29fb3a3864f9ec8a0e9c44cc228a1d7abb188e68/Assurance/Components/CSHAKE/formal.json) · [QSC-CSHAKE-CBMC-CONTROL-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/cbmc/qsa-cbmc/QSC-CSHAKE-CBMC-CONTROL-002.log) |

### BINSEC

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-CSHAKE-CT-001](Results/Tests/QSC-CSHAKE-CT-001.json) | qsa_ct_short128 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/5a6ce148662299df3cdeedb37d847bc0d6f647f9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/5a6ce148662299df3cdeedb37d847bc0d6f647f9/Assurance/Components/CSHAKE/formal.json) · [QSC-CSHAKE-CT-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/binsec/qsa-binsec/QSC-CSHAKE-CT-001.log) |
| [QSC-CSHAKE-CT-002](Results/Tests/QSC-CSHAKE-CT-002.json) | qsa_ct_short256 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/5a6ce148662299df3cdeedb37d847bc0d6f647f9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/5a6ce148662299df3cdeedb37d847bc0d6f647f9/Assurance/Components/CSHAKE/formal.json) · [QSC-CSHAKE-CT-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/binsec/qsa-binsec/QSC-CSHAKE-CT-002.log) |
| [QSC-CSHAKE-CT-003](Results/Tests/QSC-CSHAKE-CT-003.json) | qsa_ct_short512 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/5a6ce148662299df3cdeedb37d847bc0d6f647f9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/5a6ce148662299df3cdeedb37d847bc0d6f647f9/Assurance/Components/CSHAKE/formal.json) · [QSC-CSHAKE-CT-003.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/binsec/qsa-binsec/QSC-CSHAKE-CT-003.log) |
| [QSC-CSHAKE-CT-004](Results/Tests/QSC-CSHAKE-CT-004.json) | qsa_ct_long256 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/5a6ce148662299df3cdeedb37d847bc0d6f647f9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/5a6ce148662299df3cdeedb37d847bc0d6f647f9/Assurance/Components/CSHAKE/formal.json) · [QSC-CSHAKE-CT-004.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/binsec/qsa-binsec/QSC-CSHAKE-CT-004.log) |
| [QSC-CSHAKE-CT-005](Results/Tests/QSC-CSHAKE-CT-005.json) | qsa_ct_prefix256 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/5a6ce148662299df3cdeedb37d847bc0d6f647f9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/5a6ce148662299df3cdeedb37d847bc0d6f647f9/Assurance/Components/CSHAKE/formal.json) · [QSC-CSHAKE-CT-005.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/binsec/qsa-binsec/QSC-CSHAKE-CT-005.log) |
| [QSC-CSHAKE-CT-006](Results/Tests/QSC-CSHAKE-CT-006.json) | qsa_ct_update256 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/5a6ce148662299df3cdeedb37d847bc0d6f647f9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/5a6ce148662299df3cdeedb37d847bc0d6f647f9/Assurance/Components/CSHAKE/formal.json) · [QSC-CSHAKE-CT-006.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/binsec/qsa-binsec/QSC-CSHAKE-CT-006.log) |
| [QSC-CSHAKE-CT-CONTROL-001](Results/Tests/QSC-CSHAKE-CT-CONTROL-001.json) | qsa_ct_positive | 1 | control_qualified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/5a6ce148662299df3cdeedb37d847bc0d6f647f9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/5a6ce148662299df3cdeedb37d847bc0d6f647f9/Assurance/Components/CSHAKE/formal.json) · [QSC-CSHAKE-CT-CONTROL-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/binsec/qsa-binsec/QSC-CSHAKE-CT-CONTROL-001.log) |
| [QSC-CSHAKE-CT-CONTROL-002](Results/Tests/QSC-CSHAKE-CT-CONTROL-002.json) | qsa_ct_negative | 1 | control_qualified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/5a6ce148662299df3cdeedb37d847bc0d6f647f9/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/5a6ce148662299df3cdeedb37d847bc0d6f647f9/Assurance/Components/CSHAKE/formal.json) · [QSC-CSHAKE-CT-CONTROL-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/binsec/qsa-binsec/QSC-CSHAKE-CT-CONTROL-002.log) |

### COVERAGE

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-CSHAKE-COV-001](Results/Tests/QSC-CSHAKE-COV-001.json) | coverage qualification | 1 | executed: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Common/Runners/gcc_analysis.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Components/CSHAKE/analysis.json) · [coverage-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/primary/qsa-cshake-analysis/coverage-run.log) |

### BINARY

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-CSHAKE-BINARY-001](Results/Tests/QSC-CSHAKE-BINARY-001.json) | binary qualification | 1 | extracted_review_pending: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Common/Runners/gcc_analysis.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/d82a0d091a590cbea6d91e8deb71ad741ddbef0f/Assurance/Components/CSHAKE/analysis.json) · [binary-qsc_cshake128_compute.log](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/primary/qsa-cshake-analysis/binary-qsc_cshake128_compute.log) |

## 5. Technical assessment

Message, function-name and customization-domain reference correspondence, byte-oriented framing, continuation and documented direct-state update. No parallel cSHAKE export is claimed. All 369 hosted named group executions passed with zero reported sanitizer diagnostics. Historical scalar timing, bounded and relational evidence supports the evaluated targets under their recorded conditions. The shared state lifecycle has corroborating release-binary/object observations (five linked Linux x64, three MSVC COFF object pairs and two ARM64 relocation checks).

| Shared compiled inventory | Functions | Lines | Branch observations |
|---|---:|---:|---:|
| historical GCC scalar | 61/61 (100.00%) | 3,266/3,273 (99.79%) | 828/1,464 (56.56%) |
| hosted GCC AVX2 | 69/69 (100.00%) | 3,727/3,735 (99.79%) | 922/1,584 (58.21%) |
| hosted GCC AVX512 | 76/76 (100.00%) | 4,351/4,360 (99.79%) | 1,032/1,736 (59.45%) |
| hosted GCC ARM64 NEON | 69/69 (100.00%) | 3,542/3,549 (99.80%) | 851/1,488 (57.19%) |
| hosted GCC ARM64 SHA3 extension | 69/69 (100.00%) | 3,328/3,335 (99.79%) | 856/1,496 (57.22%) |
| hosted GCC ARM64 portable | 61/61 (100.00%) | 3,266/3,273 (99.79%) | 828/1,464 (56.56%) |

Each row identifies a distinct **shared** compiled sha3.c inventory, not an additive or construction-specific denominator. The historical selected-function measurements above retain their original scope. Full functions reached and high measured line coverage complement the deterministic reference and boundary evidence; branch coverage is reported as observed.

The [platform qualification](../Keccak/Results/Supplemental/PlatformQualification.md) establishes GCC unrolled, GCC/Clang ARM64 portable and SHA3-extension execution, and actual Visual Studio AVX, AVX2 and AVX512 project-library execution. Fourteen Linux CMake integration smoke builds passed across the two campaigns. The timing, CBMC and BINSEC analyses concern the original scalar models; native timing, dedicated fuzzing, branch feasibility and broader formal/binary semantics are separate analytical disciplines recorded in the [shared acceptance register](../Keccak/Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json). Standard constructions and QSC extensions retain their respective reference and dependency contracts.

## 6. Evidence and reproduction

- [Component test index and all historical records](Results/README.md)
- [Per-profile/group results, compiler settings and binary identities](Results/supplemental-qualification.json)
- [Technical assessment](Analysis/README.md) · [Claims](Results/claims.json) · [Applicability](Results/applicability.json)
- [Original hosted archive IDs, repository paths and digests](../Keccak/Results/Supplemental/archive-index.json) · [Supplemental SHA-256 manifest](../Keccak/Results/Supplemental/SHA256SUMS)
- [Original historical archive index](../Keccak/Results/Primary/QSA-01E/archive-index.json) · [Original historical SHA-256 manifest](../Keccak/Results/Primary/QSA-01E/SHA256SUMS)
- [Dependency records](../../dependency-map.json) · [Repository-present SHA-256 manifest](../../SHA256SUMS)

The primary records preserve exact execution outcomes and source identities; current platform results are linked above.

[Return to assurance overview](../../README.md)

[Global integrity manifest](../../SHA256SUMS).
