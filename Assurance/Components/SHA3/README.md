# SHA-3 and Keccak-f[1600]

[Assurance overview](../../README.md) · [All individual executions and logs](Results/README.md) · [Structured results](Results/results.json) · [Claims](Results/claims.json) · [Coverage](Results/coverage.json) · [Artifacts](Results/artifacts.json) · [Applicability](Results/applicability.json)

SHA-3 is a sponge-based hash family. QSC qualifies the compact and unrolled 24-round Keccak-f[1600] permutations, domain-specific absorption, incremental processing, direct full-block updates and state disposal. SHA3-256 and SHA3-512 are FIPS 202 constructions; SHA3-128 is a separately identified QRCS extension with its own reference contract.

**Qualified workload:** 24-round compact and unrolled Keccak-f[1600], SHA3-256/512, QSC SHA3-128 extension
**Tested source:** [`9f152147ba5cec62b443753dad9df3e1886da880`](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880)

## Implementation architecture and security objectives

Implementation: [sha3.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/sha3.c) and [sha3.h](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/sha3.h). Shared support: [memutils.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/memutils.c) and [intutils.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/intutils.c). The standard reference basis is FIPS 202.

The reference workload establishes functional agreement within the tested input and state contracts. Sanitizer instrumentation records memory and undefined-behaviour observations. CBMC verifies bounded C-model properties for its explicit allocation, length and unwinding model; BINSEC examines relational control flow and memory addresses for its identified executable, entry points and runtime assumptions. Dudect measures timing differences between defined classes under the recorded public conditions. These disciplines establish complementary properties rather than interchangeable proofs.

## Qualification summary

The QSA-01E consolidated archive records acceptance of this component for GCC 14.2.0, Linux x86-64 scalar. Publication approval is separate. [Keccak family archive](../Keccak/README.md) preserves the original acceptance register and exact reproduction inputs.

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
| Timing target/profile executions, excluding controls | 4 |
| Raw timing observations, excluding controls | 3,999,120 |
| Maximum absolute target t-statistic | 3.372 |
| CBMC verified target executions, excluding controls | 4 |
| Reported successful CBMC property-check outcomes (sum across verified target executions) | 19,080 |
| BINSEC target executions, excluding controls | 2 |

Property-check totals count outcomes in the retained target models; common assertions may occur in multiple models. They are not counts of distinct mathematical properties.

### Statistical timing protocol

Dudect used fixed zero versus deterministic pseudorandom; identical public length. Seed `0x243f6a8885a308d3`; 50,000 requested measurements per batch, up to 21 batches, 1 warm-up batch, detection threshold 10, 1 repetition per target. Actual class counts, target statistics, controls, recorded CPU and binary identities are in the linked result records. The target results establish no detected timing difference under these conditions.

### Formal verification configuration

- **CBMC 6.8.0:** C model: arbitrary 1600-bit states, valid allocated buffers, fixed 24 rounds; initialize/dispose all documented fields; standard and explicit bounds, pointer, signed arithmetic and shift checks.
- **BINSEC 0.11.3:** Dedicated GCC scalar binary; all 25 state lanes symbolic secret, fixed public 24 rounds, fixed buffer/stack addresses; BINSEC relational execution from named entry to halt point.

GCC 14.2.0 Linux x86-64 scalar is the original accepted configuration. CBMC and BINSEC tool versions and exact command lines are linked from every target record. The shared analyzer disposition is available in the [SHA-3 analysis register](../SHA3/Analysis/README.md).


## Exact campaign profiles and reproduction

The original JSON records preserve compiler commands, source/assurance revision, tool versions, control outcomes and model constraints. The immutable workflow and configuration links identify the execution settings. Each test record contains the per-profile results and primary artifact identifiers.

| Workflow run | Recorded configuration | Original execution status | Result |
|---|---|---|---|
| 48189843907 | recorded toolchain / scalar  | executed_review_pending | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-analysis/results.json) |
| 48189843907 | gcc-14 (Ubuntu 14.2.0-4ubuntu2~24.04.1) 14.2.0 Copyright (C) 2024 Free Software Foundation, Inc. This is free software; see the source for copying conditions.  There is NO warranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.   / scalar  | pass | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/primary/qsa-extended-functional/results.json) |
| 48152572844 | recorded toolchain / scalar  | executed_review_pending | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/static/results.json) |
| 48154865281 | recorded toolchain / scalar  | screening_completed | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/timing/results.json) |
| 48189395819 | recorded toolchain / scalar  | verified | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/cbmc/qsa-cbmc/results.json) |
| 48189395819 | recorded toolchain / scalar  | verified | [Original JSON](../Keccak/Results/Primary/QSA-01E/campaigns/SHA3/binsec/qsa-binsec/results.json) |

## Detailed verification results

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

## Coverage and machine-code analysis

The [coverage register](Results/coverage.json) preserves raw denominators, selected-function records, individual unexecuted lines and branch results where available. Overlapping coverage is not summed. The original result files and binary inventories are linked from the [analysis disposition](Analysis/README.md). Formal verification applies to the actual tested executable or C-model, not automatically to a different compiler or accelerated implementation.

## Design evidence and inheritance

The standardized design reference is FIPS 202. The implementation evidence and underlying construction security are distinct; the present package does not assert a new mathematical proof. QSC-specific extensions and original constructions have separate reference contracts. The [dependency register](../../dependency-map.json) records the conditions for inheritance of common permutation, hash and utility evidence.

## Reproduction and evidence integrity

Start with a test ID, inspect the recorded tool settings and command arguments, and use the immutable source and assurance revisions. Retrieve the exact original archive and member paths from [artifacts.json](Results/artifacts.json). The delivered evidence is independent of GitHub Actions retention when all three archives are merged. The global [SHA-256 manifest](../../SHA256SUMS) covers the complete delivered package.

## Publication disposition

QSA-01E records the registered scalar campaigns as accepted. The original static-analysis, coverage, extraction and verification records remain independently traceable. No new SIMD qualification or instruction-by-instruction semantic review is asserted by this packaging operation. The accepted archive summary records the original domain-path coverage disposition.

[Return to assurance overview](../../README.md)
