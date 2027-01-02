# Keccak family platform and compiler qualification

This report covers the eight additional compiler and platform profiles. The 1,062 passing executions below form part of the [18-profile family result](../../README.md#qualification-summary). The measurements address implementation agreement on those builds. The [separate mathematical record](../../../../../Assurance-Reports/Lean4/Primitives.md) describes the model properties.

QRCS Corporation | Engineering Assurance

[Family report](../../README.md) · [Core artifact index](archive-index.json) · [Platform result register](platform-qualification.json)

**Result: 8/8 platform profiles registered PASS; 1,062/1,062 named group executions.** The supplemental campaign qualifies GCC unrolled, GCC and Clang ARM64 portable and SHA3-extension paths, and the three production Visual Studio AVX, AVX2 and AVX512 project configurations.

[Workflow execution](https://github.com/QRCS-CORP/QSC/actions/runs/50681641891) · [Source and configuration revision](https://github.com/QRCS-CORP/QSC/commit/e75a1af6fd2ec58b138da176a0e74cfd1d051b4e). The evaluated Source tree identity is `4adbbc1cd407c397090702d6109a640ba09b4180`; the 15 source/configuration identities were independently reconciled. The production C and header files were unchanged during the platform preparation; the three Visual Studio project architecture flags and qualification infrastructure were the configuration changes.

## Execution environment and results

| Qualification profile | Actual harness compiler/version | Modes | Named group executions | Result |
|---|---|---|---:|---|
| linux-aarch64-clang-arm-sha3 | Ubuntu clang version 18.1.3 (1ubuntu1) | release, asan-ubsan | 118/118 | PASS |
| linux-aarch64-clang-portable | Ubuntu clang version 18.1.3 (1ubuntu1) | release, asan-ubsan | 118/118 | PASS |
| linux-aarch64-gcc-arm-sha3 | gcc-14 (Ubuntu 14.2.0-4ubuntu2~24.04.2) 14.2.0 | release, asan-ubsan, coverage | 177/177 | PASS |
| linux-aarch64-gcc-portable | gcc-14 (Ubuntu 14.2.0-4ubuntu2~24.04.2) 14.2.0 | release, asan-ubsan, coverage | 177/177 | PASS |
| linux-x86_64-gcc-unrolled | gcc-14 (Ubuntu 14.2.0-4ubuntu2~24.04.2) 14.2.0 | release, asan-ubsan | 118/118 | PASS |
| windows-x86_64-msbuild-avx | Microsoft (R) C/C++ Optimizing Compiler Version 19.52.37032 for x64 | release, asan | 118/118 | PASS |
| windows-x86_64-msbuild-avx2 | Microsoft (R) C/C++ Optimizing Compiler Version 19.52.37032 for x64 | release, asan | 118/118 | PASS |
| windows-x86_64-msbuild-avx512 | Microsoft (R) C/C++ Optimizing Compiler Version 19.52.37032 for x64 | release, asan | 118/118 | PASS |
| **Total** | | 18 profile-mode executions | **1,062/1,062** | **PASS** |

The 59 named groups per mode comprise 12 SHA3, 18 SHAKE, 9 cSHAKE and 20 KMAC groups.

| Subject | Group executions passed |
|---|---:|
| SHA3 | 216 |
| SHAKE | 324 |
| cSHAKE | 162 |
| KMAC | 360 |
| Total | 1,062 |

| Mode | Group executions passed |
|---|---:|
| Release | 472 |
| ASan/UBSan | 295 |
| MSVC ASan | 177 |
| GCC coverage instrumentation | 118 |
| Total | 1,062 |

All expected groups completed successfully with zero sanitizer diagnostics or execution timeouts. Linux ASan/UBSan profiles use fatal sanitizer settings with leak detection enabled. MSVC ASan uses separately compiled matching-ISA isolated objects, not an instrumented MSBuild project archive. Each execution count represents one named group in one build mode.

## Visual Studio project library qualification

| MSBuild project configuration | Actual compiler architecture | Retained archive native x4/x8 exports | Linked release groups | Matching isolated ASan groups |
|---|---|---|---:|---:|
| Release-AVX-AESNI | `/arch:AVX` | No x4/x8 (expected fallback) | 59/59 | 59/59 |
| Release-AVX2-AESNI | `/arch:AVX2` | x4 present, x8 absent | 59/59 | 59/59 |
| Release-AVX512-AESNI | `/arch:AVX512` | x4 and x8 present | 59/59 | 59/59 |
| Total | 6 direct compiler command records | 3 libraries / 3 SHA3 object hashes verified | 177/177 | 177/177 |

Each profile links four release harnesses against the retained production `QSC.lib` using /MT and /LTCG. All twelve linker maps identify symbols from QSC:sha3.obj. The AVX configuration selects the applicable fallback implementation, AVX2 includes native x4, and AVX512 includes native x4/x8. MSVC ASan uses matching-ISA isolated production objects rather than an instrumented MSBuild library. The project toolset is 14.44.35207 and the harness compiler is 19.52.37032; the independently recorded identities preserve that distinction.

## ARM backend and library integration

GCC 14.2.0 and Clang 18.1.3 ran the ARM SHA3 extension configuration on SHA3-capable ARM64 CPUs with `-march=armv8.2-a+sha3`. All five applicable object disassembly checks (GCC release, ASan/UBSan and coverage; Clang release and ASan/UBSan) identify the expected EOR3, BCAX and RAX1 instruction mnemonics. The object inspection establishes use of the specified native instructions.

ARM portable profiles exercise the documented `QSC_SYSTEM_ARM_INTRINSICS_DISABLED=1` selector with `-march=armv8-a`; compiler diagnostics and derived harness gates confirm the selection. The portable selector controls explicit QSC intrinsics; compiler optimization is independent of that selector.

All five Linux profiles completed a CMake FULL Release build and the registered `qsc_profile_smoke` test. The three relevant compile-command records per integration (sha3, intutils and memutils) independently establish the requested profile flags. The registered smoke test verifies full-library build and integration for the requested profile.

## Measured coverage

Both new GCC ARM profiles retained raw gcov JSON and the counts were independently recomputed from the SHA3 translation unit.

| Profile | Functions executed | Lines executed | Branch outcomes taken |
|---|---:|---:|---:|
| linux-aarch64-gcc-arm-sha3 | 69/69 (100.00%) | 3,328/3,335 (99.79%) | 856/1,496 (57.22%) |
| linux-aarch64-gcc-portable | 61/61 (100.00%) | 3,266/3,273 (99.79%) | 828/1,464 (56.56%) |

These values are the union of the four component executions in each separately compiled instrumented SHA3 translation unit. Separate denominators correspond to different compiled configurations; branch outcomes are measured observations.

## Evidence validation and artifacts

| Verification | Result |
|---|---:|
| Hosted profile jobs | 8/8 |
| GitHub ZIP size, outer SHA-256 and CRC integrity | 8/8 |
| Internal manifest member SHA-256 checks | 780/780 |
| Independently reconciled Git source/configuration identities | 15/15 |
| Per-profile pinned source digest claims | 120/120 |
| Reference fixture byte hashes | 128/128 |
| Derived harness byte identity | 32/32 |
| Executed binary hashes / raw ordered group-log checks | 72/72 |
| Compiler feature identity gates | 72/72 |
| Isolated production object hashes | 45/45 |
| ARM SHA3 disassembly mode checks | 5/5 |
| MSBuild archive and object hash pairs / symbol checks | 3/3 |
| Windows release linker-map checks | 12/12 |
| Linux full integration and smoke checks | 5/5 |
| Additional raw GCC coverage inventories recomputed | 2/2 |

The eight original ZIPs were independently verified against GitHub metadata in the qualification evidence review. Their digest and member-count register is reproduced below; the original ZIPs are accessible through the hosted artifact links and retained together in the separate QRCS platform evidence package. The original ZIP bytes are not duplicated in this repository's current supplemental directory.

| Profile | GitHub artifact | Bytes | Member checks | Original ZIP SHA-256 |
|---|---:|---:|---:|---|
| linux-aarch64-clang-arm-sha3 | [17388063667](https://github.com/QRCS-CORP/QSC/actions/runs/50681641891/artifacts/17388063667) | 5,351,472 | 87 | `09a405fab69bdfbecddc6a940764f9474070b5bf18feb115df2a79560ab7909a` |
| linux-aarch64-clang-portable | [17388398819](https://github.com/QRCS-CORP/QSC/actions/runs/50681641891/artifacts/17388398819) | 5,007,183 | 85 | `f9955bcbfb1429007856b8cce6f0056e12eefc7b6b7df44d838f1c02e0b1ee0a` |
| linux-aarch64-gcc-arm-sha3 | [17388003621](https://github.com/QRCS-CORP/QSC/actions/runs/50681641891/artifacts/17388003621) | 5,017,039 | 131 | `54f77e57dc62000398024838a4f6fe3fe84e373582410559ff7d586e5f95a058` |
| linux-aarch64-gcc-portable | [17388737352](https://github.com/QRCS-CORP/QSC/actions/runs/50681641891/artifacts/17388737352) | 4,233,539 | 128 | `71e8f81c717496acf6732cee3e073bbc1746fe9c4f9168b2618fca8432f363ae` |
| linux-x86_64-gcc-unrolled | [17388632724](https://github.com/QRCS-CORP/QSC/actions/runs/50681641891/artifacts/17388632724) | 4,029,973 | 85 | `21e43a9128396c2ae096c187ef3272ccace330945321fa0764d7e291220207b5` |
| windows-x86_64-msbuild-avx | [17388258247](https://github.com/QRCS-CORP/QSC/actions/runs/50681641891/artifacts/17388258247) | 8,471,192 | 88 | `8679932d8b18c2595b6201df19ab3d495633bfb5f62f3727e4ebefb3e93ae2f4` |
| windows-x86_64-msbuild-avx2 | [17388104505](https://github.com/QRCS-CORP/QSC/actions/runs/50681641891/artifacts/17388104505) | 8,789,588 | 88 | `dcdf3c196a5fcb42c97d50a9a850cf90558c1c9b0a432b286b337c369215e8fb` |
| windows-x86_64-msbuild-avx512 | [17388791785](https://github.com/QRCS-CORP/QSC/actions/runs/50681641891/artifacts/17388791785) | 8,868,043 | 88 | `67e7e3df38195282fd9dc3435a7cbee34ced729123d848a7d0843965719366cf` |

## Consolidated hosted qualification

| Subject | Core | Additional platform | Combined |
|---|---:|---:|---:|
| SHA-3 | 276 | 216 | 492/492 |
| SHAKE | 414 | 324 | 738/738 |
| cSHAKE | 207 | 162 | 369/369 |
| KMAC/KMACXOF | 460 | 360 | 820/820 |
| **Total** | **1,357** | **1,062** | **2,419/2,419** |

Fourteen Linux CMake integration smoke builds passed across the two hosted campaigns. Each scope retains its source, configuration and artifact identities. Statistical timing and bounded/relational analyses retain their original scalar target scope; native timing, dedicated fuzzing, branch feasibility and broader formal/binary semantics are separate analytical disciplines.

[Platform result register](platform-qualification.json) · [Shared supplemental evidence](README.md) · [Integrity manifest](SHA256SUMS).
