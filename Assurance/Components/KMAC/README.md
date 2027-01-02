# KMAC and KMACXOF message authentication — qualification and assurance evidence

KMAC lets two parties with the same key check a message using an authentication tag. The agreed output mode and length are part of that calculation.

Known answers and independent comparisons covered the tested tag and extended-output interfaces. All 820 hosted group executions passed. The 820 groups belong to the Keccak total. The report identifies the standard variants and the separate QRCS extensions.

[Methods, results and conclusion](../../../Assurance-Reports/Components/KMAC.md) · [Qualification decision](../../qualification-status.json#L239)

[Assurance overview](../../README.md) · [Results and direct evidence](Results/README.md) · [Structured results](Results/results.json) · [Supplemental qualification](Results/supplemental-qualification.json) · [Claims](Results/claims.json) · [Coverage](Results/coverage.json) · [Artifacts](Results/artifacts.json) · [Applicability](Results/applicability.json)

[Consolidated acceptance register](../Keccak/Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json) · [Original archive index](../Keccak/Results/Supplemental/archive-index.json) · [Shared supplemental evidence](../Keccak/Results/Supplemental/README.md) · [Analysis](Analysis/README.md)

**Disposition:** Accepted for the evaluated construction and platform configuration scope. **Hosted qualification: 820/820 named group executions passed across eighteen profiles.**

## Qualification summary

KMAC and KMACXOF message authentication: Core qualification accepted; historical scalar and current native evidence. Evaluated scope: KMAC128/256/512, KMACXOF128/256/512, applicable scalar/native fixed-output x4/x8.

## 1. Technology and implementation

KMAC128/256 and KMACXOF128/256 (SP 800-185); QSC KMAC512 and KMACXOF512 extensions. Fixed-output and XOF reference correspondence, incremental processing, supported key/customization/output matrices and equal-length fixed-output four- and eight-lane equivalence. No parallel KMACXOF export is claimed.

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
| Timing target/profile executions, excluding controls | 8 |
| Raw timing observations, excluding controls | 7,998,240 |
| Maximum absolute target t-statistic | 2.417 |
| CBMC verified target executions, excluding controls | 8 |
| Reported successful CBMC property-check outcomes (sum across verified target executions) | 40,200 |
| BINSEC target executions, excluding controls | 8 |

Property-check totals count outcomes in the retained target models; common assertions may occur in multiple models. They are not counts of distinct mathematical properties.

#### Statistical timing protocol

Dudect used fixed zero versus deterministic pseudorandom; identical public length. Seed `0x243f6a8885a308d3`; 50,000 requested measurements per batch, up to 21 batches, 1 warm-up batch, detection threshold 10, 1 repetition per target. Actual class counts, target statistics, controls, recorded CPU and binary identities are in the linked result records. The target results establish no detected timing difference under these conditions.

#### Formal verification configuration

- **CBMC 6.8.0:** Exact allocated buffers, arbitrary key/message/customization bytes at fixed public lengths; KMAC and KMACXOF across three rates, exact key and customization bytepad, fragmented update and right-encoding crossing; bounds, arithmetic, pointer, state-position and unwinding assertions.
- **BINSEC 0.11.3:** Dedicated GCC scalar executable with captured initialized static libc runtime dispatch and public x86 scalars, disjoint TLS guard and clear DF; symbolic key/message/customization bytes at fixed public lengths and addresses; eight operation-specific targets, complete relational exploration required; RTM disabled in native glibc feature selection; captured dispatch targets checked for transactional-memory variants before verification.

GCC 14.2.0 Linux x86-64 scalar is the original accepted configuration. CBMC and BINSEC tool versions and exact command lines are linked from every target record. The shared analyzer disposition is available in the [SHA-3 analysis register](../SHA3/Analysis/README.md).

## 3. Execution environment

The ten accepted core profiles comprise Linux GCC and Clang x86-64 AVX2/AVX512, Linux Clang x86-64 baseline, Linux GCC and Clang ARM64 NEON, and Windows MSVC x86-64 baseline/AVX2/AVX512. Historical GCC 14.2 scalar evidence is retained. Linux uses ASan/UBSan with leak detection; MSVC uses ASan. GCC native coverage is reported separately by compiled inventory. All ten accepted profiles independently regenerated the 16 historical reference fixtures (160 shared fixture digest verifications). Effective compiler and ISA flags, backend evidence, CPU feature checks, exact binary hashes, sanitizer settings and group IDs are recorded in [the component supplemental register](Results/supplemental-qualification.json). GCC 14.2.0, Clang 18.1.3 and MSVC 19.52.37032 were observed. Release and instrumented executions require all expected groups to pass. Recorded historical timing controls are separate synthetic workloads used to confirm measurement sensitivity.

## 4. Results by discipline

### Current core profiles

The [core campaign](https://github.com/QRCS-CORP/QSC/actions/runs/50665139699) comprises ten profiles and 23 profile/mode combinations. The [platform qualification](../Keccak/Results/Supplemental/PlatformQualification.md) adds eight profiles and 18 profile/mode combinations: 360/360 additional named group executions for this component. The combined hosted total is 820/820.

| Core profile | Release | Sanitizer | Coverage | Total | Accepted attempt / artifact |
|---|---:|---:|---:|---:|---|
| linux-aarch64-clang-neon | 20 | 20 | — | 40/40 | 1 · [17381659299](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-aarch64-clang-neon-50665139699-1.zip) |
| linux-aarch64-gcc-neon | 20 | 20 | 20 | 60/60 | 1 · [17381737984](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-aarch64-gcc-neon-50665139699-1.zip) |
| linux-x86_64-clang-avx2 | 20 | 20 | — | 40/40 | 1 · [17381743008](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-avx2-50665139699-1.zip) |
| linux-x86_64-clang-avx512 | 20 | 20 | — | 40/40 | 2 · [17384327903](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-avx512-50665139699-2.zip) |
| linux-x86_64-clang-baseline | 20 | 20 | — | 40/40 | 1 · [17381981614](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-baseline-50665139699-1.zip) |
| linux-x86_64-gcc-avx2 | 20 | 20 | 20 | 60/60 | 1 · [17381364182](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-gcc-avx2-50665139699-1.zip) |
| linux-x86_64-gcc-avx512 | 20 | 20 | 20 | 60/60 | 1 · [17381099247](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-gcc-avx512-50665139699-1.zip) |
| windows-x86_64-msvc-avx2 | 20 | 20 | — | 40/40 | 1 · [17381542957](../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-avx2-50665139699-1.zip) |
| windows-x86_64-msvc-avx512 | 20 | 20 | — | 40/40 | 3 · [17383943887](../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-avx512-50665139699-3.zip) |
| windows-x86_64-msvc-baseline | 20 | 20 | — | 40/40 | 1 · [17380759967](../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-baseline-50665139699-1.zip) |
| **Total** | **200** | **200** | **60** | **460/460** | **10 profiles** |

### Historical scalar campaign

The historical QSA-01E records preserve 52 stable test IDs, 74 indexed executions and 11,092 registered deterministic subcases. 20 named functional groups per build were executed in the two historical release/sanitizer builds. The subcases are registered matrix counts rather than individually logged group outcomes. Historical and supplemental quantities are separate.

| Measurement | Recorded result |
|---|---:|
| Named functional groups per build | 20 |
| Case executions across two builds | 11,092 |
| Selected functions | 19/19 |
| Selected lines | 336/339 |
| Raw branches | 385/732 |
| Timing targets | 8 |
| CBMC targets | 8 |
| BINSEC targets | 8 |

The historical 8 measured timing targets, 8 bounded CBMC targets (40,200 successful property-check outcomes) and 8 scoped BINSEC relational targets are retained within their recorded models and environments.

### Historical campaign profiles and reproduction

The original JSON records preserve compiler commands, source/assurance revision, tool versions, control outcomes and model constraints. The immutable workflow and configuration links identify the execution settings. Each test record contains the per-profile results and primary artifact identifiers.

| Workflow run | Recorded configuration | Original execution status | Result |
|---|---|---|---|
| 48250534775 | recorded toolchain / scalar  | executed_review_pending | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-analysis/results.json) |
| 48250534775 | gcc-14 (Ubuntu 14.2.0-4ubuntu2~24.04.1) 14.2.0 Copyright (C) 2024 Free Software Foundation, Inc. This is free software; see the source for copying conditions.  There is NO warranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.   / scalar  | pass | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/results.json) |
| 48359785477 | recorded toolchain / scalar  | screening_completed | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/results.json) |
| 48359784872 | recorded toolchain / scalar  | verified | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/cbmc/qsa-cbmc/results.json) |
| 48359993737 | recorded toolchain / scalar  | selected_verified | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/binsec-initial/qsa-binsec/results.json) |
| 48389969906 | recorded toolchain / scalar  | selected_verified | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/binsec-final/qsa-binsec/results.json) |

### Historical detailed verification results

Repeated profile executions are grouped by stable test ID below. Select any ID for every execution, measured value and exact primary evidence reference. The visible runner/settings/log link identifies one recorded execution. The [complete execution index](Results/README.md) provides direct links for every profile without requiring JSON parsing.

### FUNCTIONAL

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-KMAC-FUNC-001](Results/Tests/QSC-KMAC-FUNC-001.json) | KMAC128 NIST known-answer vector | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |
| [QSC-KMAC-FUNC-002](Results/Tests/QSC-KMAC-FUNC-002.json) | KMAC256 NIST known-answer vector | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |
| [QSC-KMAC-FUNC-003](Results/Tests/QSC-KMAC-FUNC-003.json) | KMAC128 fixed-output matrix | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |
| [QSC-KMAC-FUNC-004](Results/Tests/QSC-KMAC-FUNC-004.json) | KMAC128 full incremental update | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |
| [QSC-KMAC-FUNC-005](Results/Tests/QSC-KMAC-FUNC-005.json) | KMAC128 fragmented incremental update | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |
| [QSC-KMAC-FUNC-006](Results/Tests/QSC-KMAC-FUNC-006.json) | KMAC128 KMACXOF output matrix | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |
| [QSC-KMAC-FUNC-007](Results/Tests/QSC-KMAC-FUNC-007.json) | KMAC128 four-lane scalar fallback | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |
| [QSC-KMAC-FUNC-008](Results/Tests/QSC-KMAC-FUNC-008.json) | KMAC128 eight-lane scalar fallback | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |
| [QSC-KMAC-FUNC-009](Results/Tests/QSC-KMAC-FUNC-009.json) | KMAC256 fixed-output matrix | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |
| [QSC-KMAC-FUNC-010](Results/Tests/QSC-KMAC-FUNC-010.json) | KMAC256 full incremental update | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |
| [QSC-KMAC-FUNC-011](Results/Tests/QSC-KMAC-FUNC-011.json) | KMAC256 fragmented incremental update | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |
| [QSC-KMAC-FUNC-012](Results/Tests/QSC-KMAC-FUNC-012.json) | KMAC256 KMACXOF output matrix | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |
| [QSC-KMAC-FUNC-013](Results/Tests/QSC-KMAC-FUNC-013.json) | KMAC256 four-lane scalar fallback | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |
| [QSC-KMAC-FUNC-014](Results/Tests/QSC-KMAC-FUNC-014.json) | KMAC256 eight-lane scalar fallback | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |
| [QSC-KMAC-FUNC-015](Results/Tests/QSC-KMAC-FUNC-015.json) | KMAC512 fixed-output matrix | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |
| [QSC-KMAC-FUNC-016](Results/Tests/QSC-KMAC-FUNC-016.json) | KMAC512 full incremental update | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |
| [QSC-KMAC-FUNC-017](Results/Tests/QSC-KMAC-FUNC-017.json) | KMAC512 fragmented incremental update | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |
| [QSC-KMAC-FUNC-018](Results/Tests/QSC-KMAC-FUNC-018.json) | KMAC512 KMACXOF output matrix | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |
| [QSC-KMAC-FUNC-019](Results/Tests/QSC-KMAC-FUNC-019.json) | KMAC512 four-lane scalar fallback | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |
| [QSC-KMAC-FUNC-020](Results/Tests/QSC-KMAC-FUNC-020.json) | KMAC512 eight-lane scalar fallback | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-functional/release-run.log) |

### TIMING

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-KMAC-TIMING-001](Results/Tests/QSC-KMAC-TIMING-001.json) | KMAC128 fixed-output | 1 | no_timing_difference_detected: 1; max absolute t=1.494 | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/timing.json) · [QSC-KMAC-TIMING-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-001.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-001.bin) |
| [QSC-KMAC-TIMING-002](Results/Tests/QSC-KMAC-TIMING-002.json) | KMAC256 fixed-output | 1 | no_timing_difference_detected: 1; max absolute t=1.373 | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/timing.json) · [QSC-KMAC-TIMING-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-002.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-002.bin) |
| [QSC-KMAC-TIMING-003](Results/Tests/QSC-KMAC-TIMING-003.json) | KMAC512 fixed-output | 1 | no_timing_difference_detected: 1; max absolute t=1.902 | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/timing.json) · [QSC-KMAC-TIMING-003.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-003.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-003.bin) |
| [QSC-KMAC-TIMING-004](Results/Tests/QSC-KMAC-TIMING-004.json) | KMACXOF128 rate-boundary suffix | 1 | no_timing_difference_detected: 1; max absolute t=2.417 | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/timing.json) · [QSC-KMAC-TIMING-004.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-004.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-004.bin) |
| [QSC-KMAC-TIMING-005](Results/Tests/QSC-KMAC-TIMING-005.json) | KMACXOF256 rate-boundary suffix | 1 | no_timing_difference_detected: 1; max absolute t=1.841 | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/timing.json) · [QSC-KMAC-TIMING-005.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-005.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-005.bin) |
| [QSC-KMAC-TIMING-006](Results/Tests/QSC-KMAC-TIMING-006.json) | KMACXOF512 rate-boundary suffix | 1 | no_timing_difference_detected: 1; max absolute t=1.962 | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/timing.json) · [QSC-KMAC-TIMING-006.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-006.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-006.bin) |
| [QSC-KMAC-TIMING-007](Results/Tests/QSC-KMAC-TIMING-007.json) | KMAC256 fragmented, exact bytepads and right-encoding crossing | 1 | no_timing_difference_detected: 1; max absolute t=1.893 | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/timing.json) · [QSC-KMAC-TIMING-007.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-007.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-007.bin) |
| [QSC-KMAC-TIMING-008](Results/Tests/QSC-KMAC-TIMING-008.json) | KMAC256 exact-rate key and customization bytepads | 1 | no_timing_difference_detected: 1; max absolute t=1.428 | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/timing.json) · [QSC-KMAC-TIMING-008.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-008.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-008.bin) |
| [QSC-KMAC-TIMING-CONTROL-001](Results/Tests/QSC-KMAC-TIMING-CONTROL-001.json) | Class-dependent workload | 1 | timing_difference_detected: 1; max absolute t=2204.808 | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/timing.json) · [QSC-KMAC-TIMING-CONTROL-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-CONTROL-001.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-CONTROL-001.bin) |
| [QSC-KMAC-TIMING-CONTROL-002](Results/Tests/QSC-KMAC-TIMING-CONTROL-002.json) | Fixed workload | 1 | no_timing_difference_detected: 1; max absolute t=1.499 | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/timing.json) · [QSC-KMAC-TIMING-CONTROL-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-CONTROL-002.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/timing/QSC-KMAC-TIMING-CONTROL-002.bin) |

### CBMC

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-KMAC-CBMC-001](Results/Tests/QSC-KMAC-CBMC-001.json) | qsa_cbmc_fixed128 | 1 | verified: 1; 5025 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CBMC-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/cbmc/qsa-cbmc/QSC-KMAC-CBMC-001.log) |
| [QSC-KMAC-CBMC-002](Results/Tests/QSC-KMAC-CBMC-002.json) | qsa_cbmc_fixed256 | 1 | verified: 1; 5025 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CBMC-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/cbmc/qsa-cbmc/QSC-KMAC-CBMC-002.log) |
| [QSC-KMAC-CBMC-003](Results/Tests/QSC-KMAC-CBMC-003.json) | qsa_cbmc_fixed512 | 1 | verified: 1; 5025 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CBMC-003.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/cbmc/qsa-cbmc/QSC-KMAC-CBMC-003.log) |
| [QSC-KMAC-CBMC-004](Results/Tests/QSC-KMAC-CBMC-004.json) | qsa_cbmc_xof128 | 1 | verified: 1; 5025 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CBMC-004.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/cbmc/qsa-cbmc/QSC-KMAC-CBMC-004.log) |
| [QSC-KMAC-CBMC-005](Results/Tests/QSC-KMAC-CBMC-005.json) | qsa_cbmc_xof256 | 1 | verified: 1; 5025 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CBMC-005.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/cbmc/qsa-cbmc/QSC-KMAC-CBMC-005.log) |
| [QSC-KMAC-CBMC-006](Results/Tests/QSC-KMAC-CBMC-006.json) | qsa_cbmc_xof512 | 1 | verified: 1; 5025 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CBMC-006.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/cbmc/qsa-cbmc/QSC-KMAC-CBMC-006.log) |
| [QSC-KMAC-CBMC-007](Results/Tests/QSC-KMAC-CBMC-007.json) | qsa_cbmc_fragmented256 | 1 | verified: 1; 5025 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CBMC-007.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/cbmc/qsa-cbmc/QSC-KMAC-CBMC-007.log) |
| [QSC-KMAC-CBMC-008](Results/Tests/QSC-KMAC-CBMC-008.json) | qsa_cbmc_prefix256 | 1 | verified: 1; 5025 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CBMC-008.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/cbmc/qsa-cbmc/QSC-KMAC-CBMC-008.log) |
| [QSC-KMAC-CBMC-CONTROL-001](Results/Tests/QSC-KMAC-CBMC-CONTROL-001.json) | qsa_cbmc_positive | 1 | control_qualified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CBMC-CONTROL-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/cbmc/qsa-cbmc/QSC-KMAC-CBMC-CONTROL-001.log) |
| [QSC-KMAC-CBMC-CONTROL-002](Results/Tests/QSC-KMAC-CBMC-CONTROL-002.json) | qsa_cbmc_negative | 1 | control_qualified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/04157ad18eb85fb6ef3e1b6a2178d8e0ccb9c851/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CBMC-CONTROL-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/cbmc/qsa-cbmc/QSC-KMAC-CBMC-CONTROL-002.log) |

### BINSEC

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-KMAC-CT-001](Results/Tests/QSC-KMAC-CT-001.json) | qsa_ct_fixed128 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/9dd258b27ab51295efcd1e78e0c69276f7c6b89f/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/9dd258b27ab51295efcd1e78e0c69276f7c6b89f/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CT-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/binsec-final/qsa-binsec/QSC-KMAC-CT-001.log) |
| [QSC-KMAC-CT-002](Results/Tests/QSC-KMAC-CT-002.json) | qsa_ct_fixed256 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/2c3979483b7ffd151dbfb1ab66dfdc0b08dd7a26/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/2c3979483b7ffd151dbfb1ab66dfdc0b08dd7a26/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CT-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/binsec-initial/qsa-binsec/QSC-KMAC-CT-002.log) |
| [QSC-KMAC-CT-003](Results/Tests/QSC-KMAC-CT-003.json) | qsa_ct_fixed512 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/9dd258b27ab51295efcd1e78e0c69276f7c6b89f/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/9dd258b27ab51295efcd1e78e0c69276f7c6b89f/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CT-003.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/binsec-final/qsa-binsec/QSC-KMAC-CT-003.log) |
| [QSC-KMAC-CT-004](Results/Tests/QSC-KMAC-CT-004.json) | qsa_ct_xof128 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/9dd258b27ab51295efcd1e78e0c69276f7c6b89f/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/9dd258b27ab51295efcd1e78e0c69276f7c6b89f/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CT-004.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/binsec-final/qsa-binsec/QSC-KMAC-CT-004.log) |
| [QSC-KMAC-CT-005](Results/Tests/QSC-KMAC-CT-005.json) | qsa_ct_xof256 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/9dd258b27ab51295efcd1e78e0c69276f7c6b89f/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/9dd258b27ab51295efcd1e78e0c69276f7c6b89f/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CT-005.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/binsec-final/qsa-binsec/QSC-KMAC-CT-005.log) |
| [QSC-KMAC-CT-006](Results/Tests/QSC-KMAC-CT-006.json) | qsa_ct_xof512 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/9dd258b27ab51295efcd1e78e0c69276f7c6b89f/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/9dd258b27ab51295efcd1e78e0c69276f7c6b89f/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CT-006.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/binsec-final/qsa-binsec/QSC-KMAC-CT-006.log) |
| [QSC-KMAC-CT-007](Results/Tests/QSC-KMAC-CT-007.json) | qsa_ct_fragmented256 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/9dd258b27ab51295efcd1e78e0c69276f7c6b89f/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/9dd258b27ab51295efcd1e78e0c69276f7c6b89f/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CT-007.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/binsec-final/qsa-binsec/QSC-KMAC-CT-007.log) |
| [QSC-KMAC-CT-008](Results/Tests/QSC-KMAC-CT-008.json) | qsa_ct_prefix256 | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/2c3979483b7ffd151dbfb1ab66dfdc0b08dd7a26/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/2c3979483b7ffd151dbfb1ab66dfdc0b08dd7a26/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CT-008.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/binsec-initial/qsa-binsec/QSC-KMAC-CT-008.log) |
| [QSC-KMAC-CT-CONTROL-001](Results/Tests/QSC-KMAC-CT-CONTROL-001.json) | qsa_ct_positive | 2 | control_qualified: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/2c3979483b7ffd151dbfb1ab66dfdc0b08dd7a26/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/2c3979483b7ffd151dbfb1ab66dfdc0b08dd7a26/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CT-CONTROL-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/binsec-initial/qsa-binsec/QSC-KMAC-CT-CONTROL-001.log) |
| [QSC-KMAC-CT-CONTROL-002](Results/Tests/QSC-KMAC-CT-CONTROL-002.json) | qsa_ct_negative | 2 | control_qualified: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/2c3979483b7ffd151dbfb1ab66dfdc0b08dd7a26/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/2c3979483b7ffd151dbfb1ab66dfdc0b08dd7a26/Assurance/Components/KMAC/formal.json) · [QSC-KMAC-CT-CONTROL-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/binsec-initial/qsa-binsec/QSC-KMAC-CT-CONTROL-002.log) |

### COVERAGE

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-KMAC-COV-001](Results/Tests/QSC-KMAC-COV-001.json) | coverage qualification | 1 | executed: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_analysis.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/analysis.json) · [coverage-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-analysis/coverage-run.log) |

### BINARY

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-KMAC-BINARY-001](Results/Tests/QSC-KMAC-BINARY-001.json) | binary qualification | 1 | extracted_review_pending: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Common/Runners/gcc_analysis.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/1a64835225a6cf91b81f86c92a5eb891133c4cef/Assurance/Components/KMAC/analysis.json) · [binary-qsc_kmac128_compute.log](../Keccak/Results/Primary/QSA-01E/campaigns/KMAC/primary/qsa-kmac-analysis/binary-qsc_kmac128_compute.log) |

## 5. Technical assessment

Fixed-output and XOF reference correspondence, incremental processing, supported key/customization/output matrices and equal-length fixed-output four- and eight-lane equivalence. No parallel KMACXOF export is claimed. All 820 hosted named group executions passed with zero reported sanitizer diagnostics. Historical scalar timing, bounded and relational evidence supports the evaluated targets under their recorded conditions. The shared state lifecycle has corroborating release-binary/object observations (five linked Linux x64, three MSVC COFF object pairs and two ARM64 relocation checks).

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
