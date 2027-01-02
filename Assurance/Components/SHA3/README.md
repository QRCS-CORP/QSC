# SHA-3 and Keccak-f[1600] — qualification and assurance evidence

SHA-3 turns a message into a fixed-length digest. An application should get the same bytes whether it supplies the message at once or in several updates.

The tests compared digests and the underlying permutation with independent outputs. All 492 hosted group executions passed. The 492 executions are part of the Keccak family total. The report distinguishes standard digest lengths from QRCS extensions.

[Methods, results and conclusion](../../../Assurance-Reports/Components/SHA3.md) · [Qualification decision](../../qualification-status.json#L86)

[Assurance overview](../../README.md) · [Results and direct evidence](Results/README.md) · [Structured results](Results/results.json) · [Supplemental qualification](Results/supplemental-qualification.json) · [Claims](Results/claims.json) · [Coverage](Results/coverage.json) · [Artifacts](Results/artifacts.json) · [Applicability](Results/applicability.json)

[Consolidated acceptance register](../Keccak/Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json) · [Original archive index](../Keccak/Results/Supplemental/archive-index.json) · [Shared supplemental evidence](../Keccak/Results/Supplemental/README.md) · [Analysis](Analysis/README.md)

**Disposition:** Accepted for the evaluated construction and platform configuration scope. **Hosted qualification: 492/492 named group executions passed across eighteen profiles.**

## Qualification summary

SHA-3 and Keccak-f[1600]: Core qualification accepted; historical scalar and current native evidence. Evaluated scope: SHA3-256, SHA3-512, SHA3-128 extension, Keccak-f[1600].

## 1. Technology and implementation

SHA3-256 and SHA3-512 (FIPS 202); QSC SHA3-128 extension; compact and unrolled 24-round Keccak-f[1600]. Independent digest and permutation references, one-shot/incremental and full-block operations, supported state lifecycle and disposal. SHA3-224 and SHA3-384 are not exposed by the evaluated interface.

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
| Timing target/profile executions, excluding controls | 4 |
| Raw timing observations, excluding controls | 3,999,120 |
| Maximum absolute target t-statistic | 3.372 |
| CBMC verified target executions, excluding controls | 4 |
| Reported successful CBMC property-check outcomes (sum across verified target executions) | 19,080 |
| BINSEC target executions, excluding controls | 2 |

Property-check totals count outcomes in the retained target models; common assertions may occur in multiple models. They are not counts of distinct mathematical properties.

#### Statistical timing protocol

Dudect used fixed zero versus deterministic pseudorandom; identical public length. Seed `0x243f6a8885a308d3`; 50,000 requested measurements per batch, up to 21 batches, 1 warm-up batch, detection threshold 10, 1 repetition per target. Actual class counts, target statistics, controls, recorded CPU and binary identities are in the linked result records. The target results establish no detected timing difference under these conditions.

#### Formal verification configuration

- **CBMC 6.8.0:** C model: arbitrary 1600-bit states, valid allocated buffers, fixed 24 rounds; initialize/dispose all documented fields; standard and explicit bounds, pointer, signed arithmetic and shift checks.
- **BINSEC 0.11.3:** Dedicated GCC scalar binary; all 25 state lanes symbolic secret, fixed public 24 rounds, fixed buffer/stack addresses; BINSEC relational execution from named entry to halt point.

GCC 14.2.0 Linux x86-64 scalar is the original accepted configuration. CBMC and BINSEC tool versions and exact command lines are linked from every target record. The shared analyzer disposition is available in the [SHA-3 analysis register](../SHA3/Analysis/README.md).

## 3. Execution environment

The ten accepted core profiles comprise Linux GCC and Clang x86-64 AVX2/AVX512, Linux Clang x86-64 baseline, Linux GCC and Clang ARM64 NEON, and Windows MSVC x86-64 baseline/AVX2/AVX512. Historical GCC 14.2 scalar evidence is retained. Linux uses ASan/UBSan with leak detection; MSVC uses ASan. GCC native coverage is reported separately by compiled inventory. All ten accepted profiles independently regenerated the 16 historical reference fixtures (160 shared fixture digest verifications). Effective compiler and ISA flags, backend evidence, CPU feature checks, exact binary hashes, sanitizer settings and group IDs are recorded in [the component supplemental register](Results/supplemental-qualification.json). GCC 14.2.0, Clang 18.1.3 and MSVC 19.52.37032 were observed. Release and instrumented executions require all expected groups to pass. Recorded historical timing controls are separate synthetic workloads used to confirm measurement sensitivity.

## 4. Results by discipline

### Current core profiles

The [core campaign](https://github.com/QRCS-CORP/QSC/actions/runs/50665139699) comprises ten profiles and 23 profile/mode combinations. The [platform qualification](../Keccak/Results/Supplemental/PlatformQualification.md) adds eight profiles and 18 profile/mode combinations: 216/216 additional named group executions for this component. The combined hosted total is 492/492.

| Core profile | Release | Sanitizer | Coverage | Total | Accepted attempt / artifact |
|---|---:|---:|---:|---:|---|
| linux-aarch64-clang-neon | 12 | 12 | — | 24/24 | 1 · [17381659299](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-aarch64-clang-neon-50665139699-1.zip) |
| linux-aarch64-gcc-neon | 12 | 12 | 12 | 36/36 | 1 · [17381737984](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-aarch64-gcc-neon-50665139699-1.zip) |
| linux-x86_64-clang-avx2 | 12 | 12 | — | 24/24 | 1 · [17381743008](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-avx2-50665139699-1.zip) |
| linux-x86_64-clang-avx512 | 12 | 12 | — | 24/24 | 2 · [17384327903](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-avx512-50665139699-2.zip) |
| linux-x86_64-clang-baseline | 12 | 12 | — | 24/24 | 1 · [17381981614](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-baseline-50665139699-1.zip) |
| linux-x86_64-gcc-avx2 | 12 | 12 | 12 | 36/36 | 1 · [17381364182](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-gcc-avx2-50665139699-1.zip) |
| linux-x86_64-gcc-avx512 | 12 | 12 | 12 | 36/36 | 1 · [17381099247](../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-gcc-avx512-50665139699-1.zip) |
| windows-x86_64-msvc-avx2 | 12 | 12 | — | 24/24 | 1 · [17381542957](../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-avx2-50665139699-1.zip) |
| windows-x86_64-msvc-avx512 | 12 | 12 | — | 24/24 | 3 · [17383943887](../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-avx512-50665139699-3.zip) |
| windows-x86_64-msvc-baseline | 12 | 12 | — | 24/24 | 1 · [17380759967](../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-baseline-50665139699-1.zip) |
| **Total** | **120** | **120** | **36** | **276/276** | **10 profiles** |

### Historical scalar campaign

The historical QSA-01E records preserve 31 stable test IDs, 46 indexed executions and 534 registered deterministic subcases. 12 named functional groups per build were executed in the two historical release/sanitizer builds. The subcases are registered matrix counts rather than individually logged group outcomes. Historical and supplemental quantities are separate.

| Measurement | Recorded result |
|---|---:|
| Named functional groups per build | 12 |
| Case executions across two builds | 534 |
| Selected functions | 14/14 |
| Selected lines | 2477/2480 |
| Raw branches | 76/130 |
| Timing targets | 4 |
| CBMC targets | 4 |
| BINSEC targets | 2 |

The historical 4 measured timing targets, 4 bounded CBMC targets (19,080 successful property-check outcomes) and 2 scoped BINSEC relational targets are retained within their recorded models and environments.

### Historical campaign profiles and reproduction

The original JSON records preserve compiler commands, source/assurance revision, tool versions, control outcomes and model constraints. The immutable workflow and configuration links identify the execution settings. Each test record contains the per-profile results and primary artifact identifiers.

| Workflow run | Recorded configuration | Original execution status | Result |
|---|---|---|---|
| 48189843907 | recorded toolchain / scalar  | executed_review_pending | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-analysis/results.json) |
| 48189843907 | gcc-14 (Ubuntu 14.2.0-4ubuntu2~24.04.1) 14.2.0 Copyright (C) 2024 Free Software Foundation, Inc. This is free software; see the source for copying conditions.  There is NO warranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.   / scalar  | pass | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-functional/results.json) |
| 48152572844 | recorded toolchain / scalar  | executed_review_pending | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/static/results.json) |
| 48154865281 | recorded toolchain / scalar  | screening_completed | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/timing/results.json) |
| 48189395819 | recorded toolchain / scalar  | verified | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/cbmc/qsa-cbmc/results.json) |
| 48189395819 | recorded toolchain / scalar  | verified | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/binsec/qsa-binsec/results.json) |

### Historical detailed verification results

Repeated profile executions are grouped by stable test ID below. Select any ID for every execution, measured value and exact primary evidence reference. The visible runner/settings/log link identifies one recorded execution. The [complete execution index](Results/README.md) provides direct links for every profile without requiring JSON parsing.

### FUNCTIONAL

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-SHA3-FUNC-001](Results/Tests/QSC-SHA3-FUNC-001.json) | Compact permutation reference equivalence | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Components/SHA3/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-functional/release-run.log) |
| [QSC-SHA3-FUNC-002](Results/Tests/QSC-SHA3-FUNC-002.json) | Unrolled permutation reference equivalence | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Components/SHA3/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-functional/release-run.log) |
| [QSC-SHA3-FUNC-003](Results/Tests/QSC-SHA3-FUNC-003.json) | SHA3-256 independent digest vectors | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Components/SHA3/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-functional/release-run.log) |
| [QSC-SHA3-FUNC-004](Results/Tests/QSC-SHA3-FUNC-004.json) | SHA3-512 independent digest vectors | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Components/SHA3/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-functional/release-run.log) |
| [QSC-SHA3-FUNC-005](Results/Tests/QSC-SHA3-FUNC-005.json) | QSC SHA3-128 extension vectors | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Components/SHA3/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-functional/release-run.log) |
| [QSC-SHA3-FUNC-006](Results/Tests/QSC-SHA3-FUNC-006.json) | SHA3-256 incremental boundaries | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Components/SHA3/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-functional/release-run.log) |
| [QSC-SHA3-FUNC-007](Results/Tests/QSC-SHA3-FUNC-007.json) | SHA3-512 incremental boundaries | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Components/SHA3/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-functional/release-run.log) |
| [QSC-SHA3-FUNC-008](Results/Tests/QSC-SHA3-FUNC-008.json) | QSC SHA3-128 incremental boundaries | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Components/SHA3/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-functional/release-run.log) |
| [QSC-SHA3-FUNC-009](Results/Tests/QSC-SHA3-FUNC-009.json) | Keccak context disposal | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Components/SHA3/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-functional/release-run.log) |
| [QSC-SHA3-FUNC-010](Results/Tests/QSC-SHA3-FUNC-010.json) | SHA3-256 direct full-block updates | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Components/SHA3/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-functional/release-run.log) |
| [QSC-SHA3-FUNC-011](Results/Tests/QSC-SHA3-FUNC-011.json) | SHA3-512 direct full-block updates | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Components/SHA3/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-functional/release-run.log) |
| [QSC-SHA3-FUNC-012](Results/Tests/QSC-SHA3-FUNC-012.json) | QSC SHA3-128 direct full-block updates | 2 | pass: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Common/Runners/gcc_functional.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Components/SHA3/profile.json) · [release-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-functional/release-run.log) |

### TIMING

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-SHA3-TIMING-001](Results/Tests/QSC-SHA3-TIMING-001.json) | Compact Keccak-f[1600] | 1 | no_timing_difference_detected: 1; max absolute t=1.296 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ae14bf8f2f746e3bffe8b3f5c5ddeb813615a1ee/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ae14bf8f2f746e3bffe8b3f5c5ddeb813615a1ee/Assurance/Components/SHA3/timing.json) · [QSC-SHA3-TIMING-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/timing/QSC-SHA3-TIMING-001.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/timing/QSC-SHA3-TIMING-001.bin) |
| [QSC-SHA3-TIMING-002](Results/Tests/QSC-SHA3-TIMING-002.json) | Unrolled Keccak-f[1600] | 1 | no_timing_difference_detected: 1; max absolute t=1.889 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ae14bf8f2f746e3bffe8b3f5c5ddeb813615a1ee/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ae14bf8f2f746e3bffe8b3f5c5ddeb813615a1ee/Assurance/Components/SHA3/timing.json) · [QSC-SHA3-TIMING-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/timing/QSC-SHA3-TIMING-002.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/timing/QSC-SHA3-TIMING-002.bin) |
| [QSC-SHA3-TIMING-003](Results/Tests/QSC-SHA3-TIMING-003.json) | SHA3-256 32-byte input | 1 | no_timing_difference_detected: 1; max absolute t=2.363 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ae14bf8f2f746e3bffe8b3f5c5ddeb813615a1ee/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ae14bf8f2f746e3bffe8b3f5c5ddeb813615a1ee/Assurance/Components/SHA3/timing.json) · [QSC-SHA3-TIMING-003.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/timing/QSC-SHA3-TIMING-003.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/timing/QSC-SHA3-TIMING-003.bin) |
| [QSC-SHA3-TIMING-004](Results/Tests/QSC-SHA3-TIMING-004.json) | SHA3-256 257-byte input | 1 | no_timing_difference_detected: 1; max absolute t=3.372 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ae14bf8f2f746e3bffe8b3f5c5ddeb813615a1ee/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ae14bf8f2f746e3bffe8b3f5c5ddeb813615a1ee/Assurance/Components/SHA3/timing.json) · [QSC-SHA3-TIMING-004.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/timing/QSC-SHA3-TIMING-004.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/timing/QSC-SHA3-TIMING-004.bin) |
| [QSC-SHA3-TIMING-CONTROL-001](Results/Tests/QSC-SHA3-TIMING-CONTROL-001.json) | Class-dependent workload positive control | 1 | timing_difference_detected: 1; max absolute t=225.279 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ae14bf8f2f746e3bffe8b3f5c5ddeb813615a1ee/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ae14bf8f2f746e3bffe8b3f5c5ddeb813615a1ee/Assurance/Components/SHA3/timing.json) · [QSC-SHA3-TIMING-CONTROL-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/timing/QSC-SHA3-TIMING-CONTROL-001.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/timing/QSC-SHA3-TIMING-CONTROL-001.bin) |
| [QSC-SHA3-TIMING-CONTROL-002](Results/Tests/QSC-SHA3-TIMING-CONTROL-002.json) | Fixed-workload negative control | 1 | no_timing_difference_detected: 1; max absolute t=1.592 | [Runner](https://github.com/QRCS-CORP/QSC/blob/ae14bf8f2f746e3bffe8b3f5c5ddeb813615a1ee/Assurance/Common/Runners/gcc_timing.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/ae14bf8f2f746e3bffe8b3f5c5ddeb813615a1ee/Assurance/Components/SHA3/timing.json) · [QSC-SHA3-TIMING-CONTROL-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/timing/QSC-SHA3-TIMING-CONTROL-002.log) · [Raw trace](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/timing/QSC-SHA3-TIMING-CONTROL-002.bin) |

### CBMC

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-SHA3-CBMC-001](Results/Tests/QSC-SHA3-CBMC-001.json) | qsa_cbmc_initialize | 1 | verified: 1; 4770 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Components/SHA3/formal.json) · [QSC-SHA3-CBMC-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/cbmc/qsa-cbmc/QSC-SHA3-CBMC-001.log) |
| [QSC-SHA3-CBMC-002](Results/Tests/QSC-SHA3-CBMC-002.json) | qsa_cbmc_dispose | 1 | verified: 1; 4770 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Components/SHA3/formal.json) · [QSC-SHA3-CBMC-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/cbmc/qsa-cbmc/QSC-SHA3-CBMC-002.log) |
| [QSC-SHA3-CBMC-003](Results/Tests/QSC-SHA3-CBMC-003.json) | qsa_cbmc_compact | 1 | verified: 1; 4770 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Components/SHA3/formal.json) · [QSC-SHA3-CBMC-003.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/cbmc/qsa-cbmc/QSC-SHA3-CBMC-003.log) |
| [QSC-SHA3-CBMC-004](Results/Tests/QSC-SHA3-CBMC-004.json) | qsa_cbmc_unrolled | 1 | verified: 1; 4770 successful properties | [Runner](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Components/SHA3/formal.json) · [QSC-SHA3-CBMC-004.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/cbmc/qsa-cbmc/QSC-SHA3-CBMC-004.log) |
| [QSC-SHA3-CBMC-CONTROL-001](Results/Tests/QSC-SHA3-CBMC-CONTROL-001.json) | qsa_cbmc_positive | 1 | control_qualified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Components/SHA3/formal.json) · [QSC-SHA3-CBMC-CONTROL-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/cbmc/qsa-cbmc/QSC-SHA3-CBMC-CONTROL-001.log) |
| [QSC-SHA3-CBMC-CONTROL-002](Results/Tests/QSC-SHA3-CBMC-CONTROL-002.json) | qsa_cbmc_negative | 1 | control_qualified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Components/SHA3/formal.json) · [QSC-SHA3-CBMC-CONTROL-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/cbmc/qsa-cbmc/QSC-SHA3-CBMC-CONTROL-002.log) |

### BINSEC

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-SHA3-CT-001](Results/Tests/QSC-SHA3-CT-001.json) | qsa_ct_compact | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Components/SHA3/formal.json) · [QSC-SHA3-CT-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/binsec/qsa-binsec/QSC-SHA3-CT-001.log) |
| [QSC-SHA3-CT-002](Results/Tests/QSC-SHA3-CT-002.json) | qsa_ct_unrolled | 1 | verified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Components/SHA3/formal.json) · [QSC-SHA3-CT-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/binsec/qsa-binsec/QSC-SHA3-CT-002.log) |
| [QSC-SHA3-CT-CONTROL-001](Results/Tests/QSC-SHA3-CT-CONTROL-001.json) | qsa_ct_positive | 1 | control_qualified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Components/SHA3/formal.json) · [QSC-SHA3-CT-CONTROL-001.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/binsec/qsa-binsec/QSC-SHA3-CT-CONTROL-001.log) |
| [QSC-SHA3-CT-CONTROL-002](Results/Tests/QSC-SHA3-CT-CONTROL-002.json) | qsa_ct_negative | 1 | control_qualified: 1 | [Runner](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Common/Runners/formal.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/93a28cc1fddcf2e26d8c02e223bfa9cc63a3712d/Assurance/Components/SHA3/formal.json) · [QSC-SHA3-CT-CONTROL-002.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/binsec/qsa-binsec/QSC-SHA3-CT-CONTROL-002.log) |

### STATIC

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-SHA3-STATIC-001](Results/Tests/QSC-SHA3-STATIC-001.json) | static qualification | 2 | executed_no_diagnostics: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Common/Runners/gcc_analysis.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Components/SHA3/analysis.json) · [static-sha3.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-analysis/static-sha3.log) |

### COVERAGE

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-SHA3-COV-001](Results/Tests/QSC-SHA3-COV-001.json) | coverage qualification | 2 | executed: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Common/Runners/gcc_analysis.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Components/SHA3/analysis.json) · [coverage-run.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-analysis/coverage-run.log) |

### BINARY

| Test ID | Description | Executions | Recorded outcomes | Evidence |
|---|---|---:|---|---|
| [QSC-SHA3-BINARY-001](Results/Tests/QSC-SHA3-BINARY-001.json) | binary qualification | 2 | extracted_review_pending: 2 | [Runner](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Common/Runners/gcc_analysis.py) · [Settings](https://github.com/QRCS-CORP/QSC/blob/6f6981ca9796b4fd821c2ece3bd7d77691a6b75a/Assurance/Components/SHA3/analysis.json) · [binary-qsc_keccak_permute_p1600c.log](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-analysis/binary-qsc_keccak_permute_p1600c.log) |

## 5. Technical assessment

Independent digest and permutation references, one-shot/incremental and full-block operations, supported state lifecycle and disposal. SHA3-224 and SHA3-384 are not exposed by the evaluated interface. All 492 hosted named group executions passed with zero reported sanitizer diagnostics. Historical scalar timing, bounded and relational evidence supports the evaluated targets under their recorded conditions. The shared state lifecycle has corroborating release-binary/object observations (five linked Linux x64, three MSVC COFF object pairs and two ARM64 relocation checks).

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
