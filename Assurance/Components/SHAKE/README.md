# SHAKE extendable-output functions — qualification and assurance evidence

SHAKE produces as many output bytes as the caller requests. A second read must continue at the next byte, even when the first read stopped inside a block.

All 738 hosted group executions passed. The comparisons covered both split input and successive reads of the output stream. Count these executions once within the Keccak family. A result applies to the selected function and output length.

[Methods, results and conclusion](../../../Assurance-Reports/Components/SHAKE.md) · [Qualification decision](../../qualification-status.json#L137)

[Assurance overview](../../README.md) · [Results and direct evidence](Results/README.md) · [Structured results](Results/results.json) · [Supplemental qualification](Results/supplemental-qualification.json) · [Claims](Results/claims.json) · [Coverage](Results/coverage.json) · [Artifacts](Results/artifacts.json) · [Applicability](Results/applicability.json)

[Consolidated acceptance register](../Keccak/Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json) · [Original archive index](../Keccak/Results/Supplemental/archive-index.json) · [Shared supplemental evidence](../Keccak/Results/Supplemental/README.md) · [Analysis](Analysis/README.md)

**Disposition:** Accepted for the evaluated construction and platform configuration scope. **Hosted qualification: 738/738 named group executions passed across eighteen profiles.**

## Qualification summary

SHAKE extendable-output functions: Core qualification accepted; historical scalar and current native evidence. Evaluated scope: SHAKE128, SHAKE256, SHAKE512 extension, applicable scalar/native x4/x8.

## 1. Technology and implementation

SHAKE128 and SHAKE256 (FIPS 202); QSC SHAKE512 extension. One-shot and incremental absorption/squeezing, full-block continuation, output-length boundaries and equal-length four- and eight-lane equivalence on the applicable qualified native and scalar configurations.

The historical scalar campaign is pinned to [`9f152147ba5cec62b443753dad9df3e1886da880`](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880). Hosted core execution is pinned to [`867b83da22e208113b409a0ec67adbc2f5f97fdf`](https://github.com/QRCS-CORP/QSC/commit/867b83da22e208113b409a0ec67adbc2f5f97fdf), Source tree `531d76a3e833d86118f33921566a02800de1e86b`. The ten relevant implementation, dependency and configuration blobs were reconciled as identical. Standard constructions and QSC extensions have separate reference applicability. Acceptance covers the tested byte-oriented interface and standard 24-round permutation.

### Implementation architecture and security objectives

Implementation: [sha3.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/sha3.c) and [sha3.h](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/sha3.h). Shared support: [memutils.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/memutils.c) and [intutils.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/intutils.c). The standard reference basis is FIPS 202.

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
| Timing target/profile executions, excluding controls | 7 |
| Raw timing observations, excluding controls | 6,998,460 |
| Maximum absolute target t-statistic | 2.146 |
| CBMC verified target executions, excluding controls | 7 |
| Reported successful CBMC property-check outcomes (sum across verified target executions) | 34,644 |
| BINSEC target executions, excluding controls | 7 |

Property-check totals count outcomes in the retained target models; common assertions may occur in multiple models. They are not counts of distinct mathematical properties.

#### Statistical timing protocol

Dudect used fixed zero versus deterministic pseudorandom; identical public length. Seed `0x243f6a8885a308d3`; 50,000 requested measurements per batch, up to 21 batches, 1 warm-up batch, detection threshold 10, 1 repetition per target. Actual class counts, target statistics, controls, recorded CPU and binary identities are in the linked result records. The target results establish no detected timing difference under these conditions.

#### Formal verification configuration

- **CBMC 6.8.0:** CBMC exact allocated buffers, arbitrary message bytes, six fixed public one-shot length pairs and fragmented SHAKE256 state-position contracts; bounds, pointer, signed arithmetic, shift and unwinding checks.
- **BINSEC 0.11.3:** Dedicated GCC scalar executable with actual initialized static glibc dispatch slots and public x86 runtime scalars captured at main; restricted CPU feature profile; symbolic 264-byte input, fixed public buffer addresses and lengths; six one-shot length pairs and fragmented SHAKE256; relational execution from named entry to halt; concrete disjoint TLS region and shared initialized public stack guard; SysV direction flag clear.
- **BINSEC 0.11.3:** Dedicated GCC scalar executable with actual initialized static glibc dispatch slots and public x86 runtime scalars captured at main; restricted CPU feature profile; symbolic 264-byte input, fixed public buffer addresses and lengths; six one-shot length pairs and fragmented SHAKE256; relational execution from named entry to halt; concrete disjoint TLS region and shared initialized public stack guard; SysV direction flag clear; RTM disabled in native glibc feature selection; captured dispatch targets checked for transactional-memory variants before verification.

GCC 14.2.0 Linux x86-64 scalar is the original accepted configuration. CBMC and BINSEC tool versions and exact command lines are linked from every target record. The shared analyzer disposition is available in the [SHA-3 analysis register](../SHA3/Analysis/README.md).

## 3. Execution environment

The ten accepted core profiles comprise Linux GCC and Clang x86-64 AVX2/AVX512, Linux Clang x86-64 baseline, Linux GCC and Clang ARM64 NEON, and Windows MSVC x86-64 baseline/AVX2/AVX512. Historical GCC 14.2 scalar evidence is retained. Linux uses ASan/UBSan with leak detection; MSVC uses ASan. GCC native coverage is reported separately by compiled inventory. All ten accepted profiles independently regenerated the 16 historical reference fixtures (160 shared fixture digest verifications). Effective compiler and ISA flags, backend evidence, CPU feature checks, exact binary hashes, sanitizer settings and group IDs are recorded in [the component supplemental register](Results/supplemental-qualification.json). GCC 14.2.0, Clang 18.1.3 and MSVC 19.52.37032 were observed. Release and instrumented executions require all expected groups to pass. Recorded historical timing controls are separate synthetic workloads used to confirm measurement sensitivity.

## 4. Results by discipline

### Current core profiles

The [core campaign](https://github.com/QRCS-CORP/QSC/actions/runs/50665139699) comprises ten profiles and 23 profile/mode combinations. The [platform qualification](../Keccak/Results/Supplemental/PlatformQualification.md) adds eight profiles and 18 profile/mode combinations: 324/324 additional named group executions for this component. The combined hosted total is 738/738.

| Core profile | Release | Sanitizer | Coverage | Total | Accepted attempt / artifact |
|---|---:|---:|---:|---:|---|
| linux-aarch64-clang-neon | 18 | 18 | — | 36/36 | 1 · [17381659299](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-aarch64-clang-neon-50665139699-1.zip) |
| linux-aarch64-gcc-neon | 18 | 18 | 18 | 54/54 | 1 · [17381737984](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-aarch64-gcc-neon-50665139699-1.zip) |
| linux-x86_64-clang-avx2 | 18 | 18 | — | 36/36 | 1 · [17381743008](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-avx2-50665139699-1.zip) |
| linux-x86_64-clang-avx512 | 18 | 18 | — | 36/36 | 2 · [17384327903](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-avx512-50665139699-2.zip) |
| linux-x86_64-clang-baseline | 18 | 18 | — | 36/36 | 1 · [17381981614](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-baseline-50665139699-1.zip) |
| linux-x86_64-gcc-avx2 | 18 | 18 | 18 | 54/54 | 1 · [17381364182](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-gcc-avx2-50665139699-1.zip) |
| linux-x86_64-gcc-avx512 | 18 | 18 | 18 | 54/54 | 1 · [17381099247](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-gcc-avx512-50665139699-1.zip) |
| windows-x86_64-msvc-avx2 | 18 | 18 | — | 36/36 | 1 · [17381542957](../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-avx2-50665139699-1.zip) |
| windows-x86_64-msvc-avx512 | 18 | 18 | — | 36/36 | 3 · [17383943887](../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-avx512-50665139699-3.zip) |
| windows-x86_64-msvc-baseline | 18 | 18 | — | 36/36 | 1 · [17380759967](../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-baseline-50665139699-1.zip) |
| **Total** | **180** | **180** | **54** | **414/414** | **10 profiles** |

### Historical scalar campaign

The historical QSA-01E records preserve 47 stable test IDs, 67 indexed executions and 4,704 registered deterministic subcases. 18 named functional groups per build were executed in the two historical release/sanitizer builds. The subcases are registered matrix counts rather than individually logged group outcomes. Historical and supplemental quantities are separate.

| Measurement | Recorded result |
|---|---:|
| Named functional groups per build | 18 |
| Case executions across two builds | 4,704 |
| Selected functions | 14/14 |
| Selected lines | 285/286 |
| Raw branches | 246/428 |
| Timing targets | 7 |
| CBMC targets | 7 |
| BINSEC targets | 7 |

The historical 7 measured timing targets, 7 bounded CBMC targets (34,644 successful property-check outcomes) and 7 scoped BINSEC relational targets are retained within their recorded models and environments.

### Historical campaign profiles and reproduction

The original JSON records preserve compiler commands, source/assurance revision, tool versions, control outcomes and model constraints. The immutable workflow and configuration links identify the execution settings. Each test record contains the per-profile results and primary artifact identifiers.

| Workflow run | Recorded configuration | Original execution status | Result |
|---|---|---|---|
| 48213855678 | recorded toolchain / scalar  | executed_review_pending | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-analysis/results.json) |
| 48213855678 | gcc-14 (Ubuntu 14.2.0-4ubuntu2~24.04.1) 14.2.0 Copyright (C) 2024 Free Software Foundation, Inc. This is free software; see the source for copying conditions.  There is NO warranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.   / scalar  | pass | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-functional/results.json) |
| 48217035010 | recorded toolchain / scalar  | screening_completed | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/timing/results.json) |
| 48217034889 | recorded toolchain / scalar  | verified | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/cbmc/qsa-cbmc/results.json) |
| 48233239644 | recorded toolchain / scalar  | selected_verified | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/binsec-initial/qsa-binsec/results.json) |
| 48390102440 | recorded toolchain / scalar  | selected_verified | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/binsec-final/qsa-binsec/results.json) |

### Historical detailed verification results

Repeated profile executions are grouped by stable test ID below. Select any ID for every execution, measured value and exact primary evidence reference. The visible runner/settings/log link identifies one recorded execution. The [complete execution index](Results/README.md) provides direct links for every profile without requiring JSON parsing.

### FUNCTIONAL

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-SHAKE-FUNC-001](Results/Tests/QSC-SHAKE-FUNC-001.json) | SHAKE128 one-shot length matrix | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-functional/release-run.log) |
| [QSC-SHAKE-FUNC-002](Results/Tests/QSC-SHAKE-FUNC-002.json) | SHAKE128 full-block continuation | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-functional/release-run.log) |
| [QSC-SHAKE-FUNC-003](Results/Tests/QSC-SHAKE-FUNC-003.json) | SHAKE128 fragmented absorb/squeeze | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-functional/release-run.log) |
| [QSC-SHAKE-FUNC-004](Results/Tests/QSC-SHAKE-FUNC-004.json) | SHAKE128 full-call incremental | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-functional/release-run.log) |
| [QSC-SHAKE-FUNC-005](Results/Tests/QSC-SHAKE-FUNC-005.json) | SHAKE128 four-lane scalar fallback | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-functional/release-run.log) |
| [QSC-SHAKE-FUNC-006](Results/Tests/QSC-SHAKE-FUNC-006.json) | SHAKE128 eight-lane scalar fallback | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-functional/release-run.log) |
| [QSC-SHAKE-FUNC-007](Results/Tests/QSC-SHAKE-FUNC-007.json) | SHAKE256 one-shot length matrix | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-functional/release-run.log) |
| [QSC-SHAKE-FUNC-008](Results/Tests/QSC-SHAKE-FUNC-008.json) | SHAKE256 full-block continuation | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-functional/release-run.log) |
| [QSC-SHAKE-FUNC-009](Results/Tests/QSC-SHAKE-FUNC-009.json) | SHAKE256 fragmented absorb/squeeze | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-functional/release-run.log) |
| [QSC-SHAKE-FUNC-010](Results/Tests/QSC-SHAKE-FUNC-010.json) | SHAKE256 full-call incremental | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-functional/release-run.log) |
| [QSC-SHAKE-FUNC-011](Results/Tests/QSC-SHAKE-FUNC-011.json) | SHAKE256 four-lane scalar fallback | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-functional/release-run.log) |
| [QSC-SHAKE-FUNC-012](Results/Tests/QSC-SHAKE-FUNC-012.json) | SHAKE256 eight-lane scalar fallback | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-functional/release-run.log) |
| [QSC-SHAKE-FUNC-013](Results/Tests/QSC-SHAKE-FUNC-013.json) | SHAKE512 one-shot length matrix | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-functional/release-run.log) |
| [QSC-SHAKE-FUNC-014](Results/Tests/QSC-SHAKE-FUNC-014.json) | SHAKE512 full-block continuation | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-functional/release-run.log) |
| [QSC-SHAKE-FUNC-015](Results/Tests/QSC-SHAKE-FUNC-015.json) | SHAKE512 fragmented absorb/squeeze | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-functional/release-run.log) |
| [QSC-SHAKE-FUNC-016](Results/Tests/QSC-SHAKE-FUNC-016.json) | SHAKE512 full-call incremental | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-functional/release-run.log) |
| [QSC-SHAKE-FUNC-017](Results/Tests/QSC-SHAKE-FUNC-017.json) | SHAKE512 four-lane scalar fallback | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-functional/release-run.log) |
| [QSC-SHAKE-FUNC-018](Results/Tests/QSC-SHAKE-FUNC-018.json) | SHAKE512 eight-lane scalar fallback | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-functional/release-run.log) |

### TIMING

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-SHAKE-TIMING-001](Results/Tests/QSC-SHAKE-TIMING-001.json) | SHAKE128, input 32, output 32 | 1 | no_timing_difference_detected: 1; max absolute t=1.921 | [Runner](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Components/SHAKE/timing.json) · [QSC-SHAKE-TIMING-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/timing/QSC-SHAKE-TIMING-001.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/timing/QSC-SHAKE-TIMING-001.bin) |
| [QSC-SHAKE-TIMING-002](Results/Tests/QSC-SHAKE-TIMING-002.json) | SHAKE128, input 257, output 337 | 1 | no_timing_difference_detected: 1; max absolute t=1.501 | [Runner](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Components/SHAKE/timing.json) · [QSC-SHAKE-TIMING-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/timing/QSC-SHAKE-TIMING-002.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/timing/QSC-SHAKE-TIMING-002.bin) |
| [QSC-SHAKE-TIMING-003](Results/Tests/QSC-SHAKE-TIMING-003.json) | SHAKE256, input 32, output 32 | 1 | no_timing_difference_detected: 1; max absolute t=1.594 | [Runner](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Components/SHAKE/timing.json) · [QSC-SHAKE-TIMING-003.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/timing/QSC-SHAKE-TIMING-003.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/timing/QSC-SHAKE-TIMING-003.bin) |
| [QSC-SHAKE-TIMING-004](Results/Tests/QSC-SHAKE-TIMING-004.json) | SHAKE256, input 257, output 273 | 1 | no_timing_difference_detected: 1; max absolute t=2.146 | [Runner](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Components/SHAKE/timing.json) · [QSC-SHAKE-TIMING-004.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/timing/QSC-SHAKE-TIMING-004.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/timing/QSC-SHAKE-TIMING-004.bin) |
| [QSC-SHAKE-TIMING-005](Results/Tests/QSC-SHAKE-TIMING-005.json) | SHAKE512, input 32, output 32 | 1 | no_timing_difference_detected: 1; max absolute t=1.969 | [Runner](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Components/SHAKE/timing.json) · [QSC-SHAKE-TIMING-005.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/timing/QSC-SHAKE-TIMING-005.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/timing/QSC-SHAKE-TIMING-005.bin) |
| [QSC-SHAKE-TIMING-006](Results/Tests/QSC-SHAKE-TIMING-006.json) | SHAKE512, input 257, output 145 | 1 | no_timing_difference_detected: 1; max absolute t=1.760 | [Runner](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Components/SHAKE/timing.json) · [QSC-SHAKE-TIMING-006.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/timing/QSC-SHAKE-TIMING-006.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/timing/QSC-SHAKE-TIMING-006.bin) |
| [QSC-SHAKE-TIMING-007](Results/Tests/QSC-SHAKE-TIMING-007.json) | Fragmented SHAKE256, input 17, output 137 | 1 | no_timing_difference_detected: 1; max absolute t=1.826 | [Runner](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Components/SHAKE/timing.json) · [QSC-SHAKE-TIMING-007.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/timing/QSC-SHAKE-TIMING-007.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/timing/QSC-SHAKE-TIMING-007.bin) |
| [QSC-SHAKE-TIMING-CONTROL-001](Results/Tests/QSC-SHAKE-TIMING-CONTROL-001.json) | Class-dependent workload | 1 | timing_difference_detected: 1; max absolute t=2398.567 | [Runner](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Components/SHAKE/timing.json) · [QSC-SHAKE-TIMING-CONTROL-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/timing/QSC-SHAKE-TIMING-CONTROL-001.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/timing/QSC-SHAKE-TIMING-CONTROL-001.bin) |
| [QSC-SHAKE-TIMING-CONTROL-002](Results/Tests/QSC-SHAKE-TIMING-CONTROL-002.json) | Fixed workload | 1 | no_timing_difference_detected: 1; max absolute t=1.656 | [Runner](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Components/SHAKE/timing.json) · [QSC-SHAKE-TIMING-CONTROL-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/timing/QSC-SHAKE-TIMING-CONTROL-002.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/timing/QSC-SHAKE-TIMING-CONTROL-002.bin) |

### CBMC

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-SHAKE-CBMC-001](Results/Tests/QSC-SHAKE-CBMC-001.json) | qsa_cbmc_shake128_short | 1 | verified: 1; 4981 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Components/SHAKE/formal.json) · [QSC-SHAKE-CBMC-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/cbmc/qsa-cbmc/QSC-SHAKE-CBMC-001.log) |
| [QSC-SHAKE-CBMC-002](Results/Tests/QSC-SHAKE-CBMC-002.json) | qsa_cbmc_shake128_long | 1 | verified: 1; 4981 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Components/SHAKE/formal.json) · [QSC-SHAKE-CBMC-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/cbmc/qsa-cbmc/QSC-SHAKE-CBMC-002.log) |
| [QSC-SHAKE-CBMC-003](Results/Tests/QSC-SHAKE-CBMC-003.json) | qsa_cbmc_shake256_short | 1 | verified: 1; 4981 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Components/SHAKE/formal.json) · [QSC-SHAKE-CBMC-003.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/cbmc/qsa-cbmc/QSC-SHAKE-CBMC-003.log) |
| [QSC-SHAKE-CBMC-004](Results/Tests/QSC-SHAKE-CBMC-004.json) | qsa_cbmc_shake256_long | 1 | verified: 1; 4981 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Components/SHAKE/formal.json) · [QSC-SHAKE-CBMC-004.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/cbmc/qsa-cbmc/QSC-SHAKE-CBMC-004.log) |
| [QSC-SHAKE-CBMC-005](Results/Tests/QSC-SHAKE-CBMC-005.json) | qsa_cbmc_shake512_short | 1 | verified: 1; 4981 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Components/SHAKE/formal.json) · [QSC-SHAKE-CBMC-005.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/cbmc/qsa-cbmc/QSC-SHAKE-CBMC-005.log) |
| [QSC-SHAKE-CBMC-006](Results/Tests/QSC-SHAKE-CBMC-006.json) | qsa_cbmc_shake512_long | 1 | verified: 1; 4981 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Components/SHAKE/formal.json) · [QSC-SHAKE-CBMC-006.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/cbmc/qsa-cbmc/QSC-SHAKE-CBMC-006.log) |
| [QSC-SHAKE-CBMC-007](Results/Tests/QSC-SHAKE-CBMC-007.json) | qsa_cbmc_incremental | 1 | verified: 1; 4758 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Components/SHAKE/formal.json) · [QSC-SHAKE-CBMC-007.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/cbmc/qsa-cbmc/QSC-SHAKE-CBMC-007.log) |
| [QSC-SHAKE-CBMC-CONTROL-001](Results/Tests/QSC-SHAKE-CBMC-CONTROL-001.json) | qsa_cbmc_positive | 1 | control_qualified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Components/SHAKE/formal.json) · [QSC-SHAKE-CBMC-CONTROL-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/cbmc/qsa-cbmc/QSC-SHAKE-CBMC-CONTROL-001.log) |
| [QSC-SHAKE-CBMC-CONTROL-002](Results/Tests/QSC-SHAKE-CBMC-CONTROL-002.json) | qsa_cbmc_negative | 1 | control_qualified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/a64b01aa5d9345c72de6c855dd2238a728ff7c65/Assurance/Components/SHAKE/formal.json) · [QSC-SHAKE-CBMC-CONTROL-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/cbmc/qsa-cbmc/QSC-SHAKE-CBMC-CONTROL-002.log) |

### BINSEC

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-SHAKE-CT-001](Results/Tests/QSC-SHAKE-CT-001.json) | qsa_ct_shake128_short | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/64ab3584835dcc98be6668bca88056305e079153/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/64ab3584835dcc98be6668bca88056305e079153/Assurance/Components/SHAKE/formal.json) · [QSC-SHAKE-CT-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/binsec-final/qsa-binsec/QSC-SHAKE-CT-001.log) |
| [QSC-SHAKE-CT-002](Results/Tests/QSC-SHAKE-CT-002.json) | qsa_ct_shake128_long | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/64ab3584835dcc98be6668bca88056305e079153/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/64ab3584835dcc98be6668bca88056305e079153/Assurance/Components/SHAKE/formal.json) · [QSC-SHAKE-CT-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/binsec-final/qsa-binsec/QSC-SHAKE-CT-002.log) |
| [QSC-SHAKE-CT-003](Results/Tests/QSC-SHAKE-CT-003.json) | qsa_ct_shake256_short | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/38f887c9d1714520007dc3acc3ab711e50e3c4aa/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/38f887c9d1714520007dc3acc3ab711e50e3c4aa/Assurance/Components/SHAKE/formal.json) · [QSC-SHAKE-CT-003.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/binsec-initial/qsa-binsec/QSC-SHAKE-CT-003.log) |
| [QSC-SHAKE-CT-004](Results/Tests/QSC-SHAKE-CT-004.json) | qsa_ct_shake256_long | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/64ab3584835dcc98be6668bca88056305e079153/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/64ab3584835dcc98be6668bca88056305e079153/Assurance/Components/SHAKE/formal.json) · [QSC-SHAKE-CT-004.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/binsec-final/qsa-binsec/QSC-SHAKE-CT-004.log) |
| [QSC-SHAKE-CT-005](Results/Tests/QSC-SHAKE-CT-005.json) | qsa_ct_shake512_short | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/64ab3584835dcc98be6668bca88056305e079153/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/64ab3584835dcc98be6668bca88056305e079153/Assurance/Components/SHAKE/formal.json) · [QSC-SHAKE-CT-005.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/binsec-final/qsa-binsec/QSC-SHAKE-CT-005.log) |
| [QSC-SHAKE-CT-006](Results/Tests/QSC-SHAKE-CT-006.json) | qsa_ct_shake512_long | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/64ab3584835dcc98be6668bca88056305e079153/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/64ab3584835dcc98be6668bca88056305e079153/Assurance/Components/SHAKE/formal.json) · [QSC-SHAKE-CT-006.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/binsec-final/qsa-binsec/QSC-SHAKE-CT-006.log) |
| [QSC-SHAKE-CT-007](Results/Tests/QSC-SHAKE-CT-007.json) | qsa_ct_incremental | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/38f887c9d1714520007dc3acc3ab711e50e3c4aa/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/38f887c9d1714520007dc3acc3ab711e50e3c4aa/Assurance/Components/SHAKE/formal.json) · [QSC-SHAKE-CT-007.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/binsec-initial/qsa-binsec/QSC-SHAKE-CT-007.log) |
| [QSC-SHAKE-CT-CONTROL-001](Results/Tests/QSC-SHAKE-CT-CONTROL-001.json) | qsa_ct_positive | 2 | control_qualified: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/38f887c9d1714520007dc3acc3ab711e50e3c4aa/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/38f887c9d1714520007dc3acc3ab711e50e3c4aa/Assurance/Components/SHAKE/formal.json) · [QSC-SHAKE-CT-CONTROL-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/binsec-initial/qsa-binsec/QSC-SHAKE-CT-CONTROL-001.log) |
| [QSC-SHAKE-CT-CONTROL-002](Results/Tests/QSC-SHAKE-CT-CONTROL-002.json) | qsa_ct_negative | 2 | control_qualified: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/38f887c9d1714520007dc3acc3ab711e50e3c4aa/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/38f887c9d1714520007dc3acc3ab711e50e3c4aa/Assurance/Components/SHAKE/formal.json) · [QSC-SHAKE-CT-CONTROL-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/binsec-initial/qsa-binsec/QSC-SHAKE-CT-CONTROL-002.log) |

### COVERAGE

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-SHAKE-COV-001](Results/Tests/QSC-SHAKE-COV-001.json) | coverage qualification | 1 | executed: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_analysis.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/analysis.json) · [coverage-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-analysis/coverage-run.log) |

### BINARY

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-SHAKE-BINARY-001](Results/Tests/QSC-SHAKE-BINARY-001.json) | binary qualification | 1 | extracted_review_pending: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Common/Runners/gcc_analysis.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ca6d63c42153af979e0e6f9d01ea5118da0c084b/Assurance/Components/SHAKE/analysis.json) · [binary-qsc_shake128_compute.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHAKE/primary/qsa-shake-analysis/binary-qsc_shake128_compute.log) |

## 5. Technical assessment

One-shot and incremental absorption/squeezing, full-block continuation, output-length boundaries and equal-length four- and eight-lane equivalence on the applicable qualified native and scalar configurations. All 738 hosted named group executions passed with zero reported sanitizer diagnostics. Historical scalar timing, bounded and relational evidence supports the evaluated targets under their recorded conditions. The shared state lifecycle has corroborating release-binary/object observations (five linked Linux x64, three MSVC COFF object pairs and two ARM64 relocation checks).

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
