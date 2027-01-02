# Keccak Supplemental Qualification

The following instructions describe the original qualification procedure. The [completed family assessment](../../../Assurance-Reports/Components/Keccak.md) records 2,419 passing group executions across 18 profiles. The [retained results](../../Components/Keccak/Results/Supplemental/README.md) distinguish the core and supplemental configurations.

This extension supplements the retained QSA-01E evidence for SHA3, SHAKE, cSHAKE and KMAC. It does not replace the original qualification, test sources or production source. The original qualification baseline is `14d2dc39f796b82a447325c2654658ba543cba12`. The exact current `Source` Git tree, configuration correction and relevant file digests are specified in [profile.json](profile.json). Historical artifact results retain their recorded source identity.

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

## Platform completion

The platform completion workflow is distinct from the original core qualification. Existing accepted evidence remains bound to its recorded checkout and manifest. The source tree in the current profile manifest incorporates the restoration of the three historical x64 Visual Studio instruction-set properties; no production C/C++ translation unit is changed.

Use **Assurance - Keccak platform completion** in GitHub Actions. The workflow runs on introduction of its own workflow file on master; subsequent execution is available through manual dispatch. Choose **all** (default), **linux**, or **visual-studio**. [platform-profile.json](platform-profile.json) records the exact source tree, source file identities, compiler profiles, settings and expected test IDs.

| Profile family | Hosted qualification |
|---|---|
| GCC x64 unrolled | Release, ASan/UBSan, full CMake integration |
| GCC and Clang ARM64 SHA3 extension | Release, ASan/UBSan, GCC coverage, actual SHA3 instruction evidence and full CMake integration |
| GCC and Clang ARM64 portable selection | Release, ASan/UBSan, GCC coverage and full CMake integration; the documented selector disables QSC ARM intrinsics explicitly |
| MSBuild x64 AVX, AVX2 and AVX512 | Actual complete Visual Studio static library and 59 linked release group executions per configuration, separate matching-ISA ASan builds |

The Visual Studio profiles first verify the processor and OS instruction-set support and compile the unmodified selected project configuration. The recorded compiler command compiling sha3.c must establish the expected /arch setting and static runtime. The actual produced QSC.lib is hashed, retained and linked to each independently derived harness, rather than substituting standalone translation units for the release library. The archive linker-member table is checked for the expected native permutation exports or scalar fallback. MSBuild AVX selects no distinct Keccak SIMD permutation. ASan uses isolated compilation with the matching ISA, not an instrumented MSBuild library. The configuration gate and case order remain identical to the previous qualification harness methodology.

The accepted earlier core profile evidence remains valid within its scope. Unavailable CPUs, failed/incomplete jobs and all retries retain their actual dispositions. No hosted profile acceptance is inferred from a prepared workflow, compile-only result, or local test. Timing, formal, branch feasibility and fuzz qualification remain separate assurance tasks.
