# cSHAKE customizable extendable-output functions

[Assurance overview](../../README.md) · [All individual executions and logs](Results/README.md) · [Structured results](Results/results.json) · [Claims](Results/claims.json) · [Coverage](Results/coverage.json) · [Artifacts](Results/artifacts.json) · [Applicability](Results/applicability.json)

cSHAKE adds encoded function-name and customization strings to the Keccak-based XOF. QSC qualifies short and multi-block messages, bytepad boundaries, block continuation and documented direct-state updates. cSHAKE128 and cSHAKE256 follow SP 800-185; cSHAKE512 and the direct-state operation have separately identified QSC reference contracts. These tests address construction-specific domain framing and state positions in addition to the shared permutation.

**Qualified workload:** cSHAKE128/256, QSC cSHAKE512 extension; customization, block continuation and documented direct-state update
**Tested source:** [`9f152147ba5cec62b443753dad9df3e1886da880`](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880)

## Implementation architecture and security objectives

Implementation: [sha3.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/sha3.c) and [sha3.h](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/sha3.h). Shared support: [memutils.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/memutils.c) and [intutils.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/intutils.c). The standard reference basis is NIST SP 800-185.

The reference workload establishes functional agreement within the tested input and state contracts. Sanitizer instrumentation records memory and undefined-behaviour observations. CBMC verifies bounded C-model properties for its explicit allocation, length and unwinding model; BINSEC examines relational control flow and memory addresses for its identified executable, entry points and runtime assumptions. Dudect measures timing differences between defined classes under the recorded public conditions. These disciplines establish complementary properties rather than interchangeable proofs.

## Qualification summary

The QSA-01E consolidated archive records acceptance of this component for GCC 14.2.0, Linux x86-64 scalar. Publication approval is separate. [Keccak family archive](../Keccak/README.md) preserves the original acceptance register and exact reproduction inputs.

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
| Timing target/profile executions, excluding controls | 6 |
| Raw timing observations, excluding controls | 5,998,680 |
| Maximum absolute target t-statistic | 3.731 |
| CBMC verified target executions, excluding controls | 6 |
| Reported successful CBMC property-check outcomes (sum across verified target executions) | 30,066 |
| BINSEC target executions, excluding controls | 6 |

Property-check totals count outcomes in the retained target models; common assertions may occur in multiple models. They are not counts of distinct mathematical properties.

### Statistical timing protocol

Dudect used fixed zero versus deterministic pseudorandom; identical public length. Seed `0x243f6a8885a308d3`; 50,000 requested measurements per batch, up to 21 batches, 1 warm-up batch, detection threshold 10, 1 repetition per target. Actual class counts, target statistics, controls, recorded CPU and binary identities are in the linked result records. The target results establish no detected timing difference under these conditions.

### Formal verification configuration

- **CBMC 6.8.0:** CBMC exact allocated input/output buffers, arbitrary message, name, customization and update bytes at fixed public lengths; six cSHAKE and prefix/update targets; bytepad position and cleared-buffer checks, direct-state position contracts; bounds, pointer, signed arithmetic, shift and unwinding assertions.
- **BINSEC 0.11.3:** Dedicated GCC scalar executable, actual initialized static glibc dispatch and public runtime scalars, disjoint TLS and shared public stack guard, SysV direction flag clear; symbolic 392-byte field buffer, fixed public lengths and addresses; six cSHAKE operation paths including exact-rate bytepad and direct-state update; complete relational exploration required for each selected target; RTM disabled in native glibc feature selection; captured dispatch targets checked for transactional-memory variants before verification.

GCC 14.2.0 Linux x86-64 scalar is the original accepted configuration. CBMC and BINSEC tool versions and exact command lines are linked from every target record. The shared analyzer disposition is available in the [SHA-3 analysis register](../SHA3/Analysis/README.md).


## Exact campaign profiles and reproduction

The original JSON records preserve compiler commands, source/assurance revision, tool versions, control outcomes and model constraints. The immutable workflow and configuration links identify the execution settings. Each test record contains the per-profile results and primary artifact identifiers.

| Workflow run | Recorded configuration | Original execution status | Result |
|---|---|---|---|
| 48238516033 | recorded toolchain / scalar  | executed_review_pending | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/primary/qsa-cshake-analysis/results.json) |
| 48238516033 | gcc-14 (Ubuntu 14.2.0-4ubuntu2~24.04.1) 14.2.0 Copyright (C) 2024 Free Software Foundation, Inc. This is free software; see the source for copying conditions.  There is NO warranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.   / scalar  | pass | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/primary/qsa-cshake-functional/results.json) |
| 48245814717 | recorded toolchain / scalar  | screening_completed | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/timing/results.json) |
| 48245814801 | recorded toolchain / scalar  | verified | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/cbmc/qsa-cbmc/results.json) |
| 48390004826 | recorded toolchain / scalar  | verified | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/CSHAKE/binsec/qsa-binsec/results.json) |

## Detailed verification results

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

## Coverage and machine-code analysis

The [coverage register](Results/coverage.json) preserves raw denominators, selected-function records, individual unexecuted lines and branch results where available. Overlapping coverage is not summed. The original result files and binary inventories are linked from the [analysis disposition](Analysis/README.md). Formal verification applies to the actual tested executable or C-model, not automatically to a different compiler or accelerated implementation.

## Design evidence and inheritance

The standardized design reference is NIST SP 800-185. The implementation evidence and underlying construction security are distinct; the present package does not assert a new mathematical proof. QSC-specific extensions and original constructions have separate reference contracts. The [dependency register](../../dependency-map.json) records the conditions for inheritance of common permutation, hash and utility evidence.

## Reproduction and evidence integrity

Start with a test ID, inspect the recorded tool settings and command arguments, and use the immutable source and assurance revisions. Retrieve the exact original archive and member paths from [artifacts.json](Results/artifacts.json). The delivered evidence is independent of GitHub Actions retention when all three archives are merged. The global [SHA-256 manifest](../../SHA256SUMS) covers the complete delivered package.

## Publication disposition

QSA-01E records the registered scalar campaigns as accepted. The original static-analysis, coverage, extraction and verification records remain independently traceable. No new SIMD qualification or instruction-by-instruction semantic review is asserted by this packaging operation. The accepted archive summary records the original domain-path coverage disposition.

[Return to assurance overview](../../README.md)
