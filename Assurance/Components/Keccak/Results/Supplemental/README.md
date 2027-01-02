# Keccak family — supplemental qualification and retention

The hosted qualification compared four constructions on ten core and eight supplemental profiles. All 1,357 core and 1,062 supplemental group executions passed. Use the [family assessment](../../../../../Assurance-Reports/Components/Keccak.md) for the combined result and [platform measurements](PlatformQualification.md) for the eight additional profiles.

[Family overview](../../README.md) · [Consolidated acceptance register](Records/KECCAK-FINAL-06-consolidated-register.json) · [Analytical report](Records/KECCAK-FINAL-06-report.md) · [Archive index](archive-index.json) · [SHA-256 manifest](SHA256SUMS)

**Hosted qualification:** 18/18 profiles; 2,419/2,419 named group executions. The ten core profiles account for 1,357 group executions; the eight [additional platform profiles](PlatformQualification.md) account for 1,062. The historical scalar evidence is retained independently.

This directory retains the 29 original core hosted ZIPs and local supplemental archive, with verified archive bytes, SHA-256 digests and the original historical primary member layout. The [platform qualification](PlatformQualification.md) records the additional eight hosted archives, their verified digests and component outcomes.

## Core campaign artifact provenance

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

The core archive inventory encompasses 29 ZIPs and 1,972 manifest-member checks across the two workflow runs. The dispositions in the table distinguish accepted profile evidence from infrastructure and compile-only observations; only accepted executions enter the qualification totals. Artifact IDs, original URLs, expiration timestamps and outer and internal manifest digests are in [archive-index.json](archive-index.json).

## Local and analytical evidence

- [Local supplemental archive](Records/KECCAK-FINAL-04-local-evidence.tar.xz): 472/472 group executions; local ASan/UBSan with environment-specific LeakSanitizer restriction.
- [Initial hosted compact records](Records/KECCAK-FINAL-05-attempt-01-records.zip) · [Accepted core hosted compact records](Records/KECCAK-FINAL-06-hosted-records.zip)
- [Recovery register](Records/KECCAK-FINAL-01-recovery-register.json) · [Source/backend coverage audit](Records/KECCAK-FINAL-02-coverage-register.json) · [Gap register](Records/KECCAK-FINAL-03-gap-register.json)
- [Final analytical acceptance](Records/KECCAK-FINAL-06-report.md) · [Consolidated machine-readable register](Records/KECCAK-FINAL-06-consolidated-register.json)

Stage-specific reports are preserved as generated. Their earlier retention and publication status describes the stage at which they were created; the current directory, archive index and publication record describe the subsequent retention and publication state.

## Reading the six stage reports

The records below describe decisions at different points in the same campaign. An open item in an early report describes what the team knew on that date. The [current family decision](../../../../../Assurance-Reports/Components/Keccak.md#4-final-technical-security-assessment) incorporates the later results.

| Report | Purpose and outcome |
|---|---|
| [01 · Recovery](Records/KECCAK-FINAL-01-report.md) | Accounted for all 207 registered historical delivery paths. |
| [02 · Source](Records/KECCAK-FINAL-02-report.md) | Compared the source within the stated scope. Native platform measurements remained separate. |
| [03 · Scalar review](Records/KECCAK-FINAL-03-report.md) | Reconciled the earlier scalar observations and identified the supplemental work. |
| [04 · Preparation](Records/KECCAK-FINAL-04-report.md) | Recorded three passing local profiles. Hosted results were still pending at that stage. |
| [05 · Initial execution](Records/KECCAK-FINAL-05-attempt-01-report.md) | Preserved the original results and the MSVC harness correction. The [platform report](PlatformQualification.md) identifies the later observations. |
| [06 · Assessment](Records/KECCAK-FINAL-06-report.md) | Recorded acceptance within the stated qualification scope. Evidence retention is a separate decision. |
