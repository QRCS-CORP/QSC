# Keccak Supplemental Qualification

This extension supplements the retained QSA-01E evidence for SHA3, SHAKE, cSHAKE and KMAC. It does not replace the original qualification, test sources or production source. The source baseline is `14d2dc39f796b82a447325c2654658ba543cba12`; the exact `Source` Git tree and relevant file digests are specified in [profile.json](profile.json).

## Execution

Merge these new files into the repository root on a branch with the identified source tree and retained QSA-01E reproduction archive. In GitHub Actions, select **Assurance - Keccak supplemental qualification**, choose **Run workflow** and select a scope:

- **core**: ten defined native/alternate-compiler qualification profiles, plus three compile-only Visual Studio configuration audits.
- **optional**: two ARM64 SHA3-extension profiles and one GCC unrolled permutation profile.
- **remaining**: the three Windows profiles and three optional profiles; targeted continuation after the initial core campaign.
- **all**: all thirteen qualification profiles and the three Visual Studio configuration audits.

The workflow is manual; no push-triggered qualification or production configuration modification is included. An unavailable CPU is recorded as not run, never as a test pass. Use a compatible authorized runner for any such profile. Compile-only MSBuild records are diagnostic evidence, not functional SIMD executions.

## Matrix and acceptance

| Compiler | Profiles | Modes |
|---|---|---|
| Linux GCC 14 x64 | AVX2, AVX512 | Release, ASan/UBSan, coverage |
| Linux Clang 18 x64 | Baseline, AVX2, AVX512 | Release, ASan/UBSan |
| Windows MSVC 19 x64 | Baseline, AVX2, AVX512 | Release, ASan |
| Linux GCC 14 ARM64 | NEON; optional ARM-SHA3 | Release, ASan/UBSan, coverage |
| Linux Clang 18 ARM64 | NEON; optional ARM-SHA3 | Release, ASan/UBSan |
| Linux GCC 14 x64 | Optional unrolled permutation | Release, ASan/UBSan |

The explicit flags, applicable CMake integration targets and CPU feature requirements are recorded for each profile. Hosted images are mutable; compiler major versions are constrained, the actual versions and command lines are recorded per run, and Python and workflow actions are pinned. GCC coverage uses its matching gcov 14. Visual Studio diagnostics obtain actual compiler command evidence from the unmodified project; they require individual inspection. No AVX1-specific Keccak SIMD path is implied by the AVX Visual Studio label.

The runner verifies the exact repository source tree, selected source/configuration file hashes, historic harness identity, independent reference generator identities and all 16 reference fixture digests. Only a temporary derivative of each historic harness adjusts the configuration gate and labels for the selected profile. For MSVC SHA3, the two read-only fixture opens use the checked CRT interface to satisfy /sdl; the original harness, fixture bytes and test sequence remain unchanged. The 59 stable functional groups (12 SHA3, 18 SHAKE, 9 cSHAKE, 20 KMAC) are directly retained in their original order. The profile gate and symbol records identify the compiled backend; names and passes must match the original group register. The executable must return zero and report a passing summary without sanitizer diagnostics. Applicable full CMake Release builds record configure/build/smoke results and relevant compilation commands; those commands must be reviewed for effective flag correspondence.

## Artifacts and interpretation

Each qualification output contains results.json, the generated fixture files, derivative harnesses, exact compiler and execute commands and logs, CPU records, implementation and executable digests, build outputs, coverage files where requested, and SHA256SUMS. Verify all archive/member digests and scope-specific results. Failed or superseded attempts must be retained. Run a new output directory for each attempt. Hosted ASan/UBSan checks retain leak detection; restricted local snapshots may disable LeakSanitizer only, retaining the address/undefined-behaviour instruments and explicitly recording the option.

Coverage measures the instrumented translation unit independently for each profile; never merge different layouts into a single denominator. General integration smoke evidence is distinct from the named component groups. Native runtime acceptance does not extend historical scoped timing or formal results to other configurations. No new timing or proof claim is introduced by this extension. A new timing experiment requires recorded calibration, class sizes, seeds, procedure and exact executable; a new formal target requires an approved model, bounds, tool identification and completed proof result. Historical scoped results and unresolved analytical obligations remain in the assurance register.

The local snapshot mode is for explicitly materialized, hash-verified evidence recovery, not a substitute for a verified full checkout or integration build. Hosted runs use the full checkout and applicable integration builds.
