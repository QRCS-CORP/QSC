# SHA-3 and Keccak-f[1600] — execution and primary evidence index

The tests compared digests and the underlying permutation with independent outputs. All 492 hosted group executions passed. The 492 executions are part of the Keccak family total. The report distinguishes standard digest lengths from QRCS extensions.

[Read the SHA3 assessment](../../../../Assurance-Reports/Components/SHA3.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L86)

[Component report](../README.md) · [Structured results](results.json) · [Supplemental qualification](supplemental-qualification.json) · [Analysis](../Analysis/README.md)

**Hosted qualification:** 492/492 named group executions across eighteen profiles. Core: 276/276; [additional platform qualification](../../Keccak/Results/Supplemental/PlatformQualification.md): 216/216.

## Core profile executions

| Core profile | Release | Sanitizer | Coverage | Total | Accepted attempt / artifact |
|---|---:|---:|---:|---:|---|
| linux-aarch64-clang-neon | 12 | 12 | — | 24/24 | 1 · [17381659299](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-aarch64-clang-neon-50665139699-1.zip) |
| linux-aarch64-gcc-neon | 12 | 12 | 12 | 36/36 | 1 · [17381737984](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-aarch64-gcc-neon-50665139699-1.zip) |
| linux-x86_64-clang-avx2 | 12 | 12 | — | 24/24 | 1 · [17381743008](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-avx2-50665139699-1.zip) |
| linux-x86_64-clang-avx512 | 12 | 12 | — | 24/24 | 2 · [17384327903](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-avx512-50665139699-2.zip) |
| linux-x86_64-clang-baseline | 12 | 12 | — | 24/24 | 1 · [17381981614](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-baseline-50665139699-1.zip) |
| linux-x86_64-gcc-avx2 | 12 | 12 | 12 | 36/36 | 1 · [17381364182](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-gcc-avx2-50665139699-1.zip) |
| linux-x86_64-gcc-avx512 | 12 | 12 | 12 | 36/36 | 1 · [17381099247](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-gcc-avx512-50665139699-1.zip) |
| windows-x86_64-msvc-avx2 | 12 | 12 | — | 24/24 | 1 · [17381542957](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-avx2-50665139699-1.zip) |
| windows-x86_64-msvc-avx512 | 12 | 12 | — | 24/24 | 3 · [17383943887](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-avx512-50665139699-3.zip) |
| windows-x86_64-msvc-baseline | 12 | 12 | — | 24/24 | 1 · [17380759967](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-baseline-50665139699-1.zip) |
| **Total** | **120** | **120** | **36** | **276/276** | **10 profiles** |

The ZIPs above retain compiler configuration, source and fixture identities, structured results, group logs, binary identities and manifests. The [platform qualification](../../Keccak/Results/Supplemental/PlatformQualification.md) identifies the eight additional workflow artifacts and verified digests. The [shared archive index](../../Keccak/Results/Supplemental/archive-index.json) preserves the complete core execution provenance.

## Historical QSA-01E execution index

31 stable IDs resolve to 46 indexed executions, including controls. Historical results and raw execution statuses retain their exact original labels.

| Test discipline or group | Indexed records | Detailed execution table |
|---|---:|---|
| binary | 2 | [Open execution table](Executions-binary.md) |
| binsec | 4 | [Open execution table](Executions-binsec.md) |
| cbmc | 6 | [Open execution table](Executions-cbmc.md) |
| coverage | 2 | [Open execution table](Executions-coverage.md) |
| functional | 24 | [Open execution table](Executions-functional.md) |
| static | 2 | [Open execution table](Executions-static.md) |
| timing | 6 | [Open execution table](Executions-timing.md) |

## Evidence integrity

[Shared supplemental evidence](../../Keccak/Results/Supplemental/README.md) · [Supplemental manifest](../../Keccak/Results/Supplemental/SHA256SUMS) · [Original historical manifest](../../Keccak/Results/Primary/QSA-01E/SHA256SUMS) · [Master manifest](../../../SHA256SUMS)
