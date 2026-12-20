# QSC Assurance — KECCAK-FINAL-05
## Initial hosted execution, diagnosis and targeted continuation

**Disposition: Initial core results verified; targeted MSVC harness repair integrated. FINAL-05 remains open pending the corrected Windows and optional-profile execution.**

Repository: QRCS-CORP/QSC  
[Initial hosted run 50662253191](https://github.com/QRCS-CORP/QSC/actions/runs/50662253191)  
Execution checkout: `e5163bcf2bea18055c482f0d4c6ee62ff94bca38`  
Production source tree: `531d76a3e833d86118f33921566a02800de1e86b`  
[Targeted repair commit](https://github.com/QRCS-CORP/QSC/commit/867b83da22e208113b409a0ec67adbc2f5f97fdf): `867b83da22e208113b409a0ec67adbc2f5f97fdf`

## 1. Executed qualification

| Profile | Release | Sanitizer | Coverage | Named group executions | Disposition |
|---|---:|---:|---:|---:|---|
| GCC x64 AVX2 | 59/59 | 59/59 | 59/59 | 177/177 | PASS |
| GCC x64 AVX512 | 59/59 | 59/59 | 59/59 | 177/177 | PASS |
| Clang x64 baseline | 59/59 | 59/59 | — | 118/118 | PASS |
| Clang x64 AVX2 | 59/59 | 59/59 | — | 118/118 | PASS |
| Clang x64 AVX512 | 59/59 | 59/59 | — | 118/118 | PASS |
| GCC ARM64 NEON | 59/59 | 59/59 | 59/59 | 177/177 | PASS |
| Clang ARM64 NEON | 59/59 | 59/59 | — | 118/118 | PASS |
| MSVC x64 baseline | 47/59 | 47/59 | — | 94/118 | Incomplete (SHA3 harness compilation) |
| MSVC x64 AVX2 | 47/59 | 47/59 | — | 94/118 | Incomplete (SHA3 harness compilation) |
| MSVC x64 AVX512 | 47/59 | 47/59 | — | 94/118 | Incomplete (SHA3 harness compilation) |
| **Total** | **554/590** | **554/590** | **177/177** | **1,285/1,357** | **72 not executed** |

Linux sanitizer profiles use ASan/UBSan; MSVC sanitizer profiles use ASan. All three Visual Studio compile-only jobs completed successfully, and the plan job completed successfully. This was the core dispatch, not the all dispatch; all three optional profiles were unexecuted. The group counts are named group executions, not unique test IDs or separately logged subcases. The historical and FINAL-04 local results are separate records; they are neither superseded nor counted above.

## 2. Windows harness diagnosis

The three Windows qualification profiles have the same diagnostic in both release and ASan modes. MSVC stops compilation of the temporary SHA3 qualification derivative with C4996 at the two fixture-open calls under /sdl. The production translation units compile. SHAKE (18 groups), cSHAKE (9 groups), and KMAC (20 groups) pass in each of both Windows modes and all three CPU profiles. SHA3 does not reach execution in those six mode/profile combinations, accounting for 72 unexecuted groups. No failing cryptographic group outcome was observed in those artifacts.

The repair addresses only the two read-only fixture-open calls in the MSVC SHA3 temporary derivative, using the checked CRT interface and explicit successful-open condition. The archived harness, independent reference generators, fixture bytes, stable group ordering, production source, source tree, compiler /sdl, sanitizer flags, and backend checks remain unchanged. It records the count of CRT-open substitutions and adds an explicit qualification-log message for a harness compilation failure. The original attempt and all original artifact hashes remain unchanged.

Local validation checked every profile/component derivative against the previous driver: 49 were byte-identical and the three MSVC SHA3 derivatives differed only at the two fixture opens. Reference harness SHA-256 identities, Python syntax, workflow YAML and the actual plan selection script were verified. This is transformation and workflow validation, not a successful MSVC build. The repaired Windows executables require hosted requalification.

## 3. Source coverage and integration

| Hosted profile | Functions | Lines | Branches |
|---|---:|---:|---:|
| GCC x64 AVX2 | 69/69 | 3,727/3,735 | 922/1,584 |
| GCC x64 AVX512 | 76/76 | 4,351/4,360 | 1,032/1,736 |
| GCC ARM64 NEON | 69/69 | 3,542/3,549 | 851/1,488 |

The three raw gcov records were independently recomputed and matched their exact recorded counts. Each compiler/backend retains its own coverage denominator. All seven Linux profiles and both accelerated Windows CMake integrations completed full Release build and registered smoke tests. The actual sha3.c compiler commands contained every requested ISA flag; Windows CMake AVX2 and AVX512 contained /arch:AVX2 and /arch:AVX512 respectively. The Windows baseline full integration had been separately recovered at the current source baseline in FINAL-04. It was not requested in this supplemental profile.

The three compile-only Visual Studio audits completed, but the recorded sha3.c compiler invocations did not contain an explicit /arch option for the Release-AVX-AESNI, Release-AVX2-AESNI, or Release-AVX512-AESNI project labels. This confirms the earlier project-setting discrepancy. Compile-only success does not establish their native SIMD execution. No protected Visual Studio configuration was changed in this repair. Treat the effective configuration review as an outstanding engineering decision, independently of the demonstrated CMake accelerated execution.

The Node.js 20 action deprecation messages are runner warnings and did not cause the failures. Action version changes were outside the targeted compiler correction.

## 4. Evidence verification

- All 13 original GitHub artifacts downloaded; byte sizes and outer SHA-256 digests matched GitHub records.
- ZIP integrity passed for every archive and all 971 original member-manifest entries matched their SHA-256 hashes.
- All 160 generated fixture files matched the exact independent reference manifest.
- The 1,285 named passing group outcomes were independently parsed from executable logs and matched the registered sequence, summary, successful exit status and binary SHA-256.
- Source-tree, checkout, tool/profile identities and applicable build-command records matched the expected campaign. Original artifacts, including the three incomplete Windows attempts, remain available in the linked GitHub run; retention expires March 20, 2027.
- The companion register records all expected and executed group IDs, configuration, CPU evidence, artifact IDs, outer checksums and original manifest checks. The compact records archive includes raw textual logs, JSON results, coverage JSON, original member manifests and the supplied workflow-log ZIP. Original compiled objects, executables and fixture bytes are in the full GitHub archives, not duplicated in the compact records archive. Those exact originals were downloaded and checked in the workspace and must be retained during final publication.

## 5. Corrected workflow and next step

The committed repair modifies only three supplemental files:

- Assurance/Extensions/Keccak/qualify.py
- Assurance/Extensions/Keccak/README.md
- .github/workflows/assurance-keccak-supplemental.yml

The profile manifest and production Source tree are unchanged. The new manual **remaining** scope selects exactly the three Windows CPU profiles and the three optional Linux profiles (GCC unrolled, GCC ARM-SHA3, Clang ARM-SHA3). It does not rerun the seven successful Linux core profiles or the three compile-only audits. Plan selection was locally confirmed for core (10), optional (3), remaining (6) and all (13).

Open the [supplemental qualification workflow](https://github.com/QRCS-CORP/QSC/actions/workflows/assurance-keccak-supplemental.yml), select Run workflow, master, and remaining. Start a fresh dispatch, not a rerun of the old commit. The connector does not expose workflow dispatch. The corrected hosted results are pending; no repair pass is claimed until verified. CPU-unavailable optional configurations must be recorded as not run, never accepted by inference.

After that run completes, download and verify all new artifacts, reconcile the final accepted profiles to exact sources and runner identities, and complete FINAL-05 before proceeding to FINAL-06.
