# QSC Assurance — KECCAK-FINAL-04
## Targeted repairs and supplemental qualification

**Disposition: Preparation completed; three local supplemental qualification profiles passed. Hosted execution and final analytical acceptance remain separate stages.**

The recovered SHA3, SHAKE, cSHAKE and KMAC campaign remains intact. The inspected source did not establish a production defect requiring repair, and the supplemental native x86 and optional unrolled results support retaining the production implementation unchanged. No historical tests or evidence were overwritten. The only repository additions are the dedicated manual workflow, profile manifest, qualification driver and its usage documentation.

Release baseline: `14d2dc39f796b82a447325c2654658ba543cba12`  
Source tree: `531d76a3e833d86118f33921566a02800de1e86b`  
Historical qualified scalar source: `9f152147ba5cec62b443753dad9df3e1886da880`

## 1. New local execution evidence

Native x86 operation was tested on the available Linux x86-64 CPU using GCC 14.2.0. The materialized source snapshot was verified against 15 manifest file identities, including 10 source/header identities and five build definition identities. Each final profile independently regenerated all 16 historical reference fixtures and verified their SHA-256 digests. The original archived harnesses were verified and reused with only temporary configuration-gate and label adaptations. Every original named functional group and its ordering were retained.

| Profile | Release groups | ASan/UBSan groups | Coverage groups | Total | Result |
|---|---:|---:|---:|---:|---|
| GCC AVX2 | 59/59 | 59/59 | 59/59 | 177/177 | PASS |
| GCC AVX512 | 59/59 | 59/59 | 59/59 | 177/177 | PASS |
| GCC unrolled | 59/59 | 59/59 | — | 118/118 | PASS |
| **Total** | **177/177** | **177/177** | **118/118** | **472/472** | **PASS** |

Each group includes its original registered subcases. The count above is **named group executions**, not distinct algorithms, unique test IDs or individually logged subcases. The final three results comprise eight profile/mode combinations and 32 component executable runs. Backend feature messages and available native symbol checks passed in every recorded build. All final local sanitizer configurations retained address and undefined-behaviour instruments and fatal diagnostics.

The initial AVX2 attempt passed all 59 release and 59 coverage groups, but its four sanitizer runs were blocked by LeakSanitizer's restricted process-inspection environment. That attempt is preserved as incomplete, not counted in the 472/472 result. A second attempt retained ASan/UBSan and disabled LeakSanitizer specifically for the local restricted environment; all 177 groups passed. Hosted Linux runs retain leak detection. The initial runner and manifest digests are recorded in that attempt; the delivered driver and profile identities correspond to the successful attempts.

## 2. Compiled-source coverage

Each native GCC coverage result is the union from the four component executables using that profile's shared instrumented sha3.c object. The prior scalar denominator is provided for comparison only.

| Profile | Functions | Lines | Branches |
|---|---:|---:|---:|
| Historical GCC scalar | 61/61 (100%) | 3,266/3,273 (99.79%) | 828/1,464 (56.56%) |
| GCC AVX2 | 69/69 (100%) | 3,727/3,735 (99.79%) | 922/1,584 (58.21%) |
| GCC AVX512 | 76/76 (100%) | 4,351/4,360 (99.79%) | 1,032/1,736 (59.45%) |

The coverage inventories differ by compiler/backend configuration. They are not pooled into a single denominator. Open line and branch dispositions require FINAL-06 review; coverage alone is not a proof of correctness.

## 3. Recovered current-release integration observations

The current source commit was independently verified on GitHub. Existing [Build QSC run 50541795142](https://github.com/QRCS-CORP/QSC/actions/runs/50541795142) contained the full library and QSCTest builds and its registered smoke test:

| Environment | Compiler | CPU target | Registered smoke |
|---|---|---|---|
| [Windows](https://github.com/QRCS-CORP/QSC/actions/runs/50541795142/job/155951097682) | MSVC 19.52.37032.0 | BASELINE | 1/1 PASS |
| [Linux](https://github.com/QRCS-CORP/QSC/actions/runs/50541795142/job/155951097953) | GNU 15.2.0 | BASELINE | 1/1 PASS |
| [macOS](https://github.com/QRCS-CORP/QSC/actions/runs/50541795142/job/155951097910) | AppleClang 21.0.0.21000101 | BASELINE | 1/1 PASS |

Logs identify compilation of sha3.c and sha3_test.c, the full profile and the successful qsc_profile_smoke result. They do not establish execution of all 59 dedicated Keccak groups, nor specific SIMD runtime qualification. Excerpts and digests of the connector-returned complete log text are retained in the evidence archive.

## 4. Hosted supplemental plan

The new workflow is manual and read-only with respect to the repository. It uses explicit named jobs and an independent profile manifest; action identities are pinned to commit SHAs and Python to 3.12.10. Compiler majors are constrained (GCC 14, Clang 18 and MSVC 19), and exact compiler versions, flags and other available tool identities are captured at execution. Hosted runner image and compiler patch versions are not immutable; a recreated job requires recorded version comparison. CPU preflight checks the explicit required features before execution and identifies unsupported CPU configurations as not run.

| Compiler / runner | Core profiles | Optional profiles |
|---|---|---|
| GCC 14 / Ubuntu 24.04 x64 | AVX2, AVX512 | Unrolled |
| Clang 18 / Ubuntu 24.04 x64 | BASELINE, AVX2, AVX512 | — |
| MSVC / Windows 2025 x64 | BASELINE, AVX2, AVX512 | — |
| GCC 14 / Ubuntu 24.04 ARM64 | NEON | ARM-SHA3 |
| Clang 18 / Ubuntu 24.04 ARM64 | NEON | ARM-SHA3 |
| **Total** | **10** | **3** |

The core additional compile-only Visual Studio matrix evaluates Release-AVX-AESNI, Release-AVX2-AESNI and Release-AVX512-AESNI using actual MSBuild diagnostic records. The current project settings do not explicitly select their historically corresponding enhanced instruction sets. The workflow therefore retains compiler commands and does not modify protected configurations or infer an executed accelerated code path.

Applicable profiles request full CMake Release build and registered smoke execution, retaining relevant compile command records. Windows baseline integration is already represented in the current GitHub run; the hosted MSVC baseline still requires the dedicated component groups and ASan. Effective full-build flag records require inspection in FINAL-05. The source-specific local tests did not perform these full integration builds.

### Execution and resource policy

- Reference source, fixture, historical harness, current source/configuration and source-tree identities are machine-readable.
- CPU prerequisites, compiler ISA flags, standard, optimizer, sanitizers and coverage options are specific to each profile.
- GNU/Clang sanitizer profiles require address/undefined-behaviour checks with fatal diagnostics; Windows requires MSVC ASan.
- GCC coverage is compiled independently with matching gcov 14. Checksums, logs and raw coverage data are retained per profile.
- Reference, per-translation-unit compile and per-component execution timeout: 180 seconds each; integration configure 180 seconds, build 900 seconds, smoke 180 seconds. Qualification job limit 45 minutes, MSBuild compile-only job limit 25 minutes.
- Original results, source and executable identity, exact commands, named group outcomes, CPU preflight and build artifacts are retained, including incomplete attempts.
- Prior scalar timing and bounded formal records remain unchanged. No additional timing experiment or formal target is justified by the functional campaign alone; no new timing seeds, sample sizes or proof claims are invented. Historical sampling and formal bounds remain in FINAL-03. If a new target is selected, its model, targets, seed, class counts, calibration, bounds and tools must be explicitly defined before execution.

## 5. Gap disposition

| ID | Outcome at this stage |
|---|---|
| K03-G01 — Native execution | Local GCC AVX2 and AVX512 qualified; remaining native hosted profiles prepared. |
| K03-G02 — Platform integration | Current baseline smoke verified on three platforms; native full-build profiles and actual MSBuild flag audit prepared, not yet run. |
| K03-G03 — Coverage | Native AVX2 and AVX512 instrumentation recorded; remaining branch/line scope and rationale reserved for analysis. |
| K03-G04 — Compiled-code semantics | Native build/symbol and executable identities captured; lifecycle semantic review remains pending. |
| K03-G05 — Timing | Historical scoped results retained; no new timing result declared. Calibration retention specified for any future approved measurement. |
| K03-G06 — Formal scope | Historical bounded and relational results retained; no new formal proof declared. Review composition and scope in FINAL-06. |
| K03-G07 — Lifecycle and robustness | Existing lifecycle/boundary groups rerun across three local profiles; no new fuzz campaign claimed. Review supported contracts for justified supplemental needs. |
| K03-G08 — Reference provenance | All 16 independent historical fixture digests reproduced for each completed local profile. |
| K03-G09 — Optional permutation | GCC unrolled profile passed 118/118 groups; ARM-SHA3 profiles prepared, CPU availability unverified. |
| K03-G10 — Diagnostics | Historical source-specific analyzer evidence retained; broader scope reviewed separately. |

## 6. Delivery and validation

The changed-files package contains four new project-relative files only, under .github/workflows and Assurance/Extensions/Keccak. No source, historical test, build configuration, ABI or license change is included. The Python runner was syntax-checked and executed locally; the workflow YAML and profile matrix were parsed/checked. The hosted workflow itself (including MSVC, Clang and ARM64 compilation) has not been executed or pushed to GitHub. It requires merge and manual dispatch in FINAL-05. Further runner-specific adjustments may be necessary after first hosted executions.

The local evidence package includes the four attempts (three complete and one retained incomplete), result JSON, raw output, build/fixture files and per-attempt manifests. All 453 entries in the original attempt manifests were independently rehashed without mismatch. Archive-level checksums provide a separate delivery-integrity record. These results identify the exact materialized snapshot; no complete Git checkout or CMake full-build claim is made for the new local execution.

## 7. Next stage

**KECCAK-FINAL-05 — Execute and verify evidence.** Merge the changed-files package at repository root, dispatch the core matrix and inspect the individual component logs, CPU preflight, compilation flags, sanitizer results and full-build logs. Execute the optional profiles on compatible CPUs as applicable. Retain and classify all attempts, recover original artifacts, verify archive/member hashes and reconcile exact result denominators. Only then assess supported configurations for FINAL-06 analytical acceptance and FINAL-07 publication.

### Delivery SHA-256

- `KECCAK-FINAL-04-changed-files.zip`: `5c4f909d8a5294ef2e645365cd7cf676ee9a03a8053a163b51607568418d5ee2`
- `KECCAK-FINAL-04-local-evidence.zip`: `7c751ba2671b5e736e8b195bdc046d1d5111d8ef0be31ff577fa73b1a133ff15`
