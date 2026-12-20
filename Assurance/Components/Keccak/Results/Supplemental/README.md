# Keccak family — supplemental qualification and retention

[Family overview](../../README.md) · [Consolidated acceptance register](Records/KECCAK-FINAL-06-consolidated-register.json) · [Analytical report](Records/KECCAK-FINAL-06-report.md) · [Archive index](archive-index.json) · [SHA-256 manifest](SHA256SUMS)

**Accepted core execution:** 10/10 profiles; 1,357/1,357 named group executions; 590 release, 590 sanitizer and 177 coverage executions. Historical scalar evidence remains separate. The three compile-only MSBuild audits are recorded without accelerated-runtime acceptance; three CPU-unavailable attempts are retained as not executed. The initial run was incomplete for 72 Windows SHA3 groups; the corrected run executed all of them successfully.

This directory retains the exact original 29 hosted ZIPs from the two runs and the local supplemental archive. Archive bytes and SHA-256 digests match the recorded originals. Retention is independent of workflow artifact expiration. The 207 missing historical Keccak primary paths were restored byte-for-byte under the original historical member layout. The original historical manifest is unchanged.

## Original hosted artifacts

| Run | Artifact ID | Disposition | Original ZIP | Verified member hashes |
|---|---:|---|---|---:|
| 50662253191 | 17380353647 | initial_attempt_retained | [keccak-linux-aarch64-clang-neon-50662253191-1.zip](Archives/50662253191/keccak-linux-aarch64-clang-neon-50662253191-1.zip) | 85 |
| 50662253191 | 17380583533 | initial_attempt_retained | [keccak-linux-aarch64-gcc-neon-50662253191-1.zip](Archives/50662253191/keccak-linux-aarch64-gcc-neon-50662253191-1.zip) | 128 |
| 50662253191 | 17380961821 | initial_attempt_retained | [keccak-linux-x86_64-clang-avx2-50662253191-1.zip](Archives/50662253191/keccak-linux-x86_64-clang-avx2-50662253191-1.zip) | 85 |
| 50662253191 | 17379539964 | initial_attempt_retained | [keccak-linux-x86_64-clang-avx512-50662253191-1.zip](Archives/50662253191/keccak-linux-x86_64-clang-avx512-50662253191-1.zip) | 85 |
| 50662253191 | 17380661778 | initial_attempt_retained | [keccak-linux-x86_64-clang-baseline-50662253191-1.zip](Archives/50662253191/keccak-linux-x86_64-clang-baseline-50662253191-1.zip) | 85 |
| 50662253191 | 17380976914 | initial_attempt_retained | [keccak-linux-x86_64-gcc-avx2-50662253191-1.zip](Archives/50662253191/keccak-linux-x86_64-gcc-avx2-50662253191-1.zip) | 128 |
| 50662253191 | 17380921042 | initial_attempt_retained | [keccak-linux-x86_64-gcc-avx512-50662253191-1.zip](Archives/50662253191/keccak-linux-x86_64-gcc-avx512-50662253191-1.zip) | 128 |
| 50662253191 | 17379694487 | initial_attempt_retained | [keccak-msbuild-Release-AVX-AESNI-50662253191-1.zip](Archives/50662253191/keccak-msbuild-Release-AVX-AESNI-50662253191-1.zip) | 2 |
| 50662253191 | 17379754369 | initial_attempt_retained | [keccak-msbuild-Release-AVX2-AESNI-50662253191-1.zip](Archives/50662253191/keccak-msbuild-Release-AVX2-AESNI-50662253191-1.zip) | 2 |
| 50662253191 | 17380925721 | initial_attempt_retained | [keccak-msbuild-Release-AVX512-AESNI-50662253191-1.zip](Archives/50662253191/keccak-msbuild-Release-AVX512-AESNI-50662253191-1.zip) | 2 |
| 50662253191 | 17381051579 | initial_attempt_retained | [keccak-windows-x86_64-msvc-avx2-50662253191-1.zip](Archives/50662253191/keccak-windows-x86_64-msvc-avx2-50662253191-1.zip) | 82 |
| 50662253191 | 17379879281 | initial_attempt_retained | [keccak-windows-x86_64-msvc-avx512-50662253191-1.zip](Archives/50662253191/keccak-windows-x86_64-msvc-avx512-50662253191-1.zip) | 82 |
| 50662253191 | 17380751782 | initial_attempt_retained | [keccak-windows-x86_64-msvc-baseline-50662253191-1.zip](Archives/50662253191/keccak-windows-x86_64-msvc-baseline-50662253191-1.zip) | 77 |
| 50665139699 | 17381659299 | accepted_profile | [keccak-linux-aarch64-clang-neon-50665139699-1.zip](Archives/50665139699/keccak-linux-aarch64-clang-neon-50665139699-1.zip) | 85 |
| 50665139699 | 17381737984 | accepted_profile | [keccak-linux-aarch64-gcc-neon-50665139699-1.zip](Archives/50665139699/keccak-linux-aarch64-gcc-neon-50665139699-1.zip) | 128 |
| 50665139699 | 17381743008 | accepted_profile | [keccak-linux-x86_64-clang-avx2-50665139699-1.zip](Archives/50665139699/keccak-linux-x86_64-clang-avx2-50665139699-1.zip) | 85 |
| 50665139699 | 17381044894 | cpu_unavailable | [keccak-linux-x86_64-clang-avx512-50665139699-1.zip](Archives/50665139699/keccak-linux-x86_64-clang-avx512-50665139699-1.zip) | 2 |
| 50665139699 | 17384327903 | accepted_profile | [keccak-linux-x86_64-clang-avx512-50665139699-2.zip](Archives/50665139699/keccak-linux-x86_64-clang-avx512-50665139699-2.zip) | 85 |
| 50665139699 | 17381981614 | accepted_profile | [keccak-linux-x86_64-clang-baseline-50665139699-1.zip](Archives/50665139699/keccak-linux-x86_64-clang-baseline-50665139699-1.zip) | 85 |
| 50665139699 | 17381364182 | accepted_profile | [keccak-linux-x86_64-gcc-avx2-50665139699-1.zip](Archives/50665139699/keccak-linux-x86_64-gcc-avx2-50665139699-1.zip) | 128 |
| 50665139699 | 17381099247 | accepted_profile | [keccak-linux-x86_64-gcc-avx512-50665139699-1.zip](Archives/50665139699/keccak-linux-x86_64-gcc-avx512-50665139699-1.zip) | 128 |
| 50665139699 | 17381871718 | compile_only_audit | [keccak-msbuild-Release-AVX-AESNI-50665139699-1.zip](Archives/50665139699/keccak-msbuild-Release-AVX-AESNI-50665139699-1.zip) | 2 |
| 50665139699 | 17381502677 | compile_only_audit | [keccak-msbuild-Release-AVX2-AESNI-50665139699-1.zip](Archives/50665139699/keccak-msbuild-Release-AVX2-AESNI-50665139699-1.zip) | 2 |
| 50665139699 | 17381692666 | compile_only_audit | [keccak-msbuild-Release-AVX512-AESNI-50665139699-1.zip](Archives/50665139699/keccak-msbuild-Release-AVX512-AESNI-50665139699-1.zip) | 2 |
| 50665139699 | 17381542957 | accepted_profile | [keccak-windows-x86_64-msvc-avx2-50665139699-1.zip](Archives/50665139699/keccak-windows-x86_64-msvc-avx2-50665139699-1.zip) | 90 |
| 50665139699 | 17382017523 | cpu_unavailable | [keccak-windows-x86_64-msvc-avx512-50665139699-1.zip](Archives/50665139699/keccak-windows-x86_64-msvc-avx512-50665139699-1.zip) | 2 |
| 50665139699 | 17385020588 | cpu_unavailable | [keccak-windows-x86_64-msvc-avx512-50665139699-2.zip](Archives/50665139699/keccak-windows-x86_64-msvc-avx512-50665139699-2.zip) | 2 |
| 50665139699 | 17383943887 | accepted_profile | [keccak-windows-x86_64-msvc-avx512-50665139699-3.zip](Archives/50665139699/keccak-windows-x86_64-msvc-avx512-50665139699-3.zip) | 90 |
| 50665139699 | 17380759967 | accepted_profile | [keccak-windows-x86_64-msvc-baseline-50665139699-1.zip](Archives/50665139699/keccak-windows-x86_64-msvc-baseline-50665139699-1.zip) | 85 |

The initial run has 13 verified ZIPs and 971 manifest-member checks; the corrected run has 16 verified ZIPs (including three CPU-unavailable records) and 1,001 checks. These are attempt counts, not distinct tests. Artifact IDs, original URLs, expiration timestamps and outer and internal manifest digests are in [archive-index.json](archive-index.json).

## Local and analytical evidence

- [Local supplemental archive](Records/KECCAK-FINAL-04-local-evidence.tar.xz): 472/472 group executions; local ASan/UBSan with environment-specific LeakSanitizer restriction.
- [Initial hosted compact records](Records/KECCAK-FINAL-05-attempt-01-records.zip) · [Corrected hosted compact records](Records/KECCAK-FINAL-06-hosted-records.zip)
- [Recovery register](Records/KECCAK-FINAL-01-recovery-register.json) · [Source/backend coverage audit](Records/KECCAK-FINAL-02-coverage-register.json) · [Gap register](Records/KECCAK-FINAL-03-gap-register.json)
- [Final analytical acceptance](Records/KECCAK-FINAL-06-report.md) · [Consolidated machine-readable register](Records/KECCAK-FINAL-06-consolidated-register.json)

Stage-specific reports are preserved as generated. Their earlier retention and publication status describes the stage at which they were created; the current directory, archive index and publication record describe the subsequent retention and publication state.
