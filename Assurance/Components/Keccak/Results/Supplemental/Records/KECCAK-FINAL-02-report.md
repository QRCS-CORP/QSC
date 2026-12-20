# QSC Assurance — KECCAK-FINAL-02
## Source, configuration and backend coverage audit

**Disposition:** Completed — source identity confirmed; historical QSA-01E scalar evidence retained within its recorded scope; native platform/backend and analytical closeout requirements carried forward. This is not final component acceptance.

**Historical qualification:** QSA-01E  •  **Repository:** QRCS-CORP/QSC  •  **Current branch:** master

Historical source commit: `9f152147ba5cec62b443753dad9df3e1886da880`

Current inspected commit: `14d2dc39f796b82a447325c2654658ba543cba12`

## 1. Source and evidence identity

All 15 historical assurance revisions represented by the recovered campaigns resolve to the same historical Source tree. The current Source tree differs, but the ten relevant implementation, dependency and configuration blobs are identical at every historical assurance revision and current master. Downloaded current bytes were independently checked against their recorded Git blob identities.

| File under Source/QSC | Git blob — historical and current |
|---|---|
| `sha3.c` | `a42c0a178acd2e51a99ccbce910b4d9a2ea492d7` |
| `sha3.h` | `679e3c307e38e5b7d50224b327b6eb01a63bd65d` |
| `intutils.c` | `895963ef2f691fdec5f566944fe12396e5c2dc57` |
| `intutils.h` | `2625ccb78b16f9b578e0b46e8fbaba92cf109591` |
| `memutils.c` | `9942d80a62e301aceaaf15215d00c1885fd3a75d` |
| `memutils.h` | `52bc4232f1b62c9065c33fc8f9ebaa085917ed09` |
| `qsccommon.h` | `1c44b7a18d42305be92c91e1afc4b27bdb2efa4a` |
| `intrinsics.h` | `0db786927144a1e1508f99c495c2e148e8f7bf4a` |
| `cpuidex.c` | `0e55218d074038b4116ed79612e4007af59657d4` |
| `cpuidex.h` | `4753fe3bd1ece901624cc808f9bae0f76f6d9412` |

Historical Source tree: `31afbd73ac18045cf89455122bdad7cf5ea879bc`  
Current Source tree: `531d76a3e833d86118f33921566a02800de1e86b`

14 of 23 recovered raw result records independently record the SHA-256 hashes of the three linked component translation units. All 42 recorded hashes match the current files. The other nine records rely on the recovered provenance and the matching repository identities; they do not supply their own translation-unit hashes.

| Translation unit | SHA-256 |
|---|---|
| `sha3.c` | `f1e1ecf2148d52578167706212d8c9621d676867b147587fd69bee23474c8385` |
| `intutils.c` | `8a539df59cafd3e0385e06ec6e2cb859455799dcb14c473b48fde2a4c376f9c6` |
| `memutils.c` | `4a506f44ce8014b62470b8dab7c07c6e3e74a49293c5863987fcbed50a30bc9e` |

The historical component test executables link sha3.c, intutils.c and memutils.c. Their direct header dependency closure includes sha3.h, intutils.h, memutils.h, qsccommon.h and intrinsics.h. The CPU-detection files were reconciled for configuration context; they are not direct linked translation units in the historical isolated harnesses. System headers, library dependencies and compiler-generated code remain specific to the tested environment. The QSCTest SHA3 test source and header also match at both revisions.

## 2. API and construction inventory

| API family | Exported functions | Scope |
|---|---:|---|
| Shared Keccak | 14 | State initialize/dispose, absorb, keyed/custom absorb, update, finalize, incremental absorb/finalize/squeeze, block squeeze, dispatch and compact/unrolled permutations |
| SHA3 | 6 | Three one-shot digest functions and initialize, update, finalize |
| SHAKE | 5 | Three one-shot functions, initialize and block squeeze |
| cSHAKE | 6 | Three one-shot functions, initialize, block squeeze and direct-state update |
| KMAC/KMACXOF | 9 | Three fixed-output, three XOF, initialize, update, finalize |
| SHAKE parallel | 6 | Three rates × four/eight lanes |
| KMAC parallel | 6 | Three rates × four/eight lanes |
| **Total unconditional exports** | **52** | All present in selected historical scalar function coverage |

Four additional conditional declarations provide native x4/x8 absorb and block-squeeze helpers; these are not decorated with QSC_EXPORT_API. They are separate from the unconditional API export count. They are not applicable to the historical scalar profile. The source also defines 28 internal static functions across the shared, x86 and ARM64 paths. The register enumerates each declaration and internal definition with source line and evidence status.

| Construction | Standard or extension | Rates (bytes) | Output | Domain |
|---|---|---|---|---|
| SHA3 256, 512 | FIPS 202 | 136, 72 | 32/64 bytes | 0x06 |
| SHA3 128 | QSC extension | 168 | 16 bytes | 0x06 |
| SHAKE 128, 256 | FIPS 202 | 168, 136 | requested variable length | 0x1F |
| SHAKE 512 | QSC extension | 72 | requested variable length | 0x1F |
| cSHAKE 128, 256 | SP 800-185 | 168, 136 | requested variable length | 0x04; SHAKE domain for empty name and customization |
| cSHAKE 512 | QSC extension | 72 | requested variable length | same construction domain |
| KMAC/KMACXOF 128, 256 | SP 800-185 | 168, 136 | requested fixed length / XOF output | 0x04 |
| KMAC/KMACXOF 512 | QSC extension | 72 | requested fixed length / XOF output | 0x04 |

SHA3-224/384 are not exposed. The 24-round standard Keccak-f[1600] permutation is the historical qualification target. Other documented QSC round counts remain distinct from the standard claim. The state includes 25 64-bit lanes, a staging buffer and position; initialization also serves as reset. Streaming and direct-state interfaces have distinct contracts. Explicit disposal remains relevant to state lifecycle, including retained keyed state. Parallel SHAKE and fixed-output KMAC accept equal-length lanes; separate parallel cSHAKE and KMACXOF exports are not present. Other constructions using shared Keccak functions require their own acceptance scope.

## 3. Recovered functional and analytical evidence

| Component | Groups/build | Cases/build | Release + ASan/UBSan cases | Selected functions | Selected lines | Selected branches | Timing | CBMC | BINSEC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| SHA3 | 12 | 267 | 534 | 14/14 | 2477/2480 | 76/130 | 4 | 4 | 2 |
| SHAKE | 18 | 2,352 | 4,704 | 14/14 | 285/286 | 246/428 | 7 | 7 | 7 |
| CSHAKE | 9 | 9,114 | 18,228 | 8/8 | 132/132 | 119/174 | 6 | 6 | 6 |
| KMAC | 20 | 5,546 | 11,092 | 19/19 | 336/339 | 385/732 | 8 | 8 | 8 |
| **Total** | **59** | **17,279** | **34,558** | — | — | — | **25** | **25** | **23** |

Eight historical release/sanitizer builds, 118 named group executions and 34,558 case executions are represented. The denominators are the instrumented selected functions recorded by the respective component campaigns; selections overlap. The union establishes 52/52 unconditional exported functions executed in scalar coverage, with 45 mapped to direct named functional groups and seven to transitive selected execution. Two static internal functions are explicitly included in selected coverage. Neither the union nor the component line/branch figures constitute whole-file coverage.

The 12 parallel exports were exercised using the historical scalar fallback. Native accelerated implementations do not inherit those execution records. The historical static analysis reports no diagnostics in its recorded scope; binary stages contain extracted instructions for 48/52 unconditional exports, but their raw status is extracted_review_pending. The selected timing targets report no detected timing difference under their registered measurement conditions. CBMC and BINSEC target completion refers to the 25 and 23 verified registered production target IDs, respectively, with controls and provisional attempts not counted as production successes. Scope, assumptions and compiled-code semantics are retained for FINAL-03.

The machine-readable register preserves the component index, artifact/run references, per-function source coverage counts and named functional associations, as well as bounded formal target associations confirmed against archived entry-point harness call inventories. The four exports not separately extracted in the indexed binary stages are not reported as unexecuted; they have selected scalar coverage.

## 4. Build and backend reconciliation

Historical CMake and current CMake differ in structure, compiler language dialect and target options. The earlier CPU target list included BASELINE and AVX2; the current list explicitly supports BASELINE, AVX, AVX2 and AVX512. Current GCC accelerated definitions include the corresponding ISA flags (and BMI2 in AVX2/AVX512 profiles). The CMake MSVC accelerated profiles supply explicit /arch options. The source/configuration identities support retention of existing scalar evidence but do not prove current full-library compilation or integration.

**Visual Studio configuration finding.** At the historical revision, the three Release-AVX-AESNI, Release-AVX2-AESNI and Release-AVX512-AESNI x64 QSC project settings specified the corresponding enhanced instruction set. At current master each is NotSet, and the inspected project settings supply no explicit /arch option for those configurations. This is a configuration-evidence issue, not a demonstrated runtime failure. Effective MSVC compiler commands, inherited properties and compiled backend identity must be captured before accepting the Visual Studio accelerated profiles. No ARM64 project execution was verified.

| Backend or compiler configuration | Path selected / applicable | Evidence / disposition |
|---|---|---|
| Historical Linux GCC x86-64 strict scalar | 24-round compact dispatch; scalar x4/x8 fallback; direct compact and unrolled primitives | passed; retain existing evidence; reconcile target semantics in FINAL-03 |
| Current Linux GCC C17 BASELINE | scalar core and scalar parallel fallback | passed (3 translation units); historical source-equivalent evidence retained; current integration runtime not independently reviewed |
| Current Linux GCC AVX | no separate AVX1 Keccak permutation; scalar parallel fallback | passed (3 translation units); platform integration/evidence gap; do not invent AVX1 Keccak backend |
| Current Linux GCC AVX2 | x4 native AVX2; x8 as two x4; scalar shared core | passed (3 translation units; x4 symbols confirmed); native runtime, sanitizers, selected coverage, compiled-code/timing/formal applicability not established |
| Current Linux GCC AVX512 | native x8, AVX2 x4 with AVX512VL branch; scalar shared core | passed (3 translation units; x4/x8 symbols confirmed); native runtime and selected backend analysis not established |
| Current Linux GCC BASELINE + unrolled option | 24-round unrolled dispatch configuration | passed (3 translation units); direct unrolled primitive historical equivalence accepted; dispatch-mode integration runtime not established |
| Linux Clang x86-64 BASELINE/AVX/AVX2/AVX512 | compiler flags and macro-gated paths as applicable | not run; unavailable locally; compiler and profile-specific execution evidence not recovered |
| Windows MSVC CMake BASELINE/AVX/AVX2/AVX512 | explicit /arch profiles for accelerated CMake builds | not run; Linux workspace; verify actual compiler command, preprocessor macros, native runtime; no MSVC UBSan assumption |
| Windows MSVC Visual Studio accelerated project configurations | configuration labels present; EnableEnhancedInstructionSet changed to NotSet; no explicit /arch switch in inspected project settings | not run; Linux workspace; verify effective compiler configuration before assigning accelerated acceptance |
| ARM64 native GCC/Clang or MSVC as supported | NEON x2 building blocks, x4/x8 composition; optional ARM SHA3 extensions; portable selector separately applicable | not run; local target unavailable; verify native runner capability and compile selection; functional, sanitizer, coverage, timing and binary/formal applicability not established |
| Big-endian guarded source | portable endian path present; native supported deployment not established | not run; determine supported deployment applicability before requiring native campaign |

No separate AVX1 Keccak SIMD permutation exists. On AVX2, x4 is native and x8 is composed from two x4 calls; on AVX-512, x8 is native and x4 remains vectorized with a feature-specific branch. ARM64 NEON provides x2 primitives and composed x4/x8 paths; the ARM SHA3 extension is separately configuration-gated and can apply to the compact permutation. A portable ARM selector is also present. These selections were inspected, not extrapolated from the scalar runtime data. Native CPU availability has not been established in this audit; an unavailable CPU is not a failed test.

### Actual compile-only observations

Local GCC 14.2.0 (Debian x86-64): 18/18 object compilations completed without diagnostics across six profiles. The three translation units were compiled directly using the inspected profile-equivalent flags; no complete CMake build, linking or execution was performed.

| Profile | ISA/dispatch observation | Objects compiled |
|---|---|---:|
| historical-scalar | Little-endian scalar | 3/3 |
| cmake-baseline | Little-endian scalar | 3/3 |
| cmake-avx | QSC_SYSTEM_HAS_AVX | 3/3 |
| cmake-avx2 | QSC_SYSTEM_HAS_AVX, QSC_SYSTEM_HAS_AVX2 | 3/3 |
| cmake-avx512 | QSC_SYSTEM_HAS_AVX, __AVX512VL__, QSC_SYSTEM_HAS_AVX512, QSC_SYSTEM_HAS_AVX2 | 3/3 |
| cmake-baseline-unrolled | QSC_KECCAK_UNROLLED_PERMUTATION | 3/3 |

Current AVX2 and AVX-512 compile-only symbol checks establish the respective native x4 and x8 paths. AVX1 does not select those native paths. The unrolled macro is verified in its separate compilation profile; the historical direct unrolled permutation test does not establish the optional dispatch configuration as a whole. The register records exact flags and object SHA-256 values.

The general QSCTest source contains scalar KAT groups and compile-gated x4/x8 equivalence tests. Build/ACVP workflows exist, including native ARM64 configuration. Their current-revision per-subject execution results were not independently established in this stage. Their existence is not counted as a passing qualification.

## 5. Findings for analytical closeout

| Priority | Finding / scope | Action |
|---|---|---|
| High | MSVC effective backend selection | Capture actual compiler command, macros and backend identity for CMake and Visual Studio accelerated profiles; correct build settings only if warranted and authorized. |
| High | Native AVX2/AVX-512 Keccak execution | Recover existing accelerated evidence if available; otherwise qualify actual native functional paths, applicable sanitizers, selected coverage, timing and compiled-code analysis. |
| High | ARM64 NEON and optional SHA3 extension | Reconcile supported native configurations and runner CPU capability; recover or obtain independently attributed evidence. |
| Medium | Compiler/OS integration | Reconcile current Windows MSVC and Linux GCC/Clang evidence, applicability of sanitizers, and supported runtime configuration. Do not repeat accepted campaigns solely on source identity. |
| Medium | Scalar selected branch scope and binary review | Reconcile unexecuted/partially covered branches, exact target scopes, inherited static diagnostics and pending binary semantic review before final acceptance. |
| Medium | Optional dispatch and extended round configurations | Determine supported contractual scope; close only relevant gaps, distinguishing direct primitive evidence from optional wrapper dispatch. |
| Medium | Standard/extension and lifecycle distinctions | Confirm fixture provenance, rate/output matrices, supported interfaces, and scope of state disposal and buffer contracts. |
| Applicability review | Big-endian and unsupported dedicated vector configurations | Determine deployment support; mark absent APIs/backends not applicable rather than as failed or untested features. |

## 6. Evidence retention and next step

The recovered SHA3 ZIP was revalidated and successfully retained in the Library after storage was made available. SHAKE, cSHAKE and KMAC recovery ZIPs were already retained. Prior evidence was not modified or regenerated. The two audit deliverables are this report and the companion coverage register. No QSC repository files, workflows, source, or evidence manifests were changed.

**Next: KECCAK-FINAL-03 — Test coverage and formal verification gap analysis.** Review the stable test records and raw observations, reference provenance, functional settings, coverage, sanitizer evidence, timing measurements, bounded proof scope and binary review. Produce a test-by-test gap register with required action, acceptance criteria and dependency impact. Use that register to request approval before substantial production repairs or supplemental scope expansion.

