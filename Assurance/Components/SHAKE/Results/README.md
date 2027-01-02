# SHAKE extendable-output functions — execution and primary evidence index

All 738 hosted group executions passed. The comparisons covered both split input and successive reads of the output stream. Count these executions once within the Keccak family. A result applies to the selected function and output length.

[Read the SHAKE assessment](../../../../Assurance-Reports/Components/SHAKE.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L137)

[Component report](../README.md) · [Structured results](results.json) · [Supplemental qualification](supplemental-qualification.json) · [Analysis](../Analysis/README.md)

**Hosted qualification:** 738/738 named group executions across eighteen profiles. Core: 414/414; [additional platform qualification](../../Keccak/Results/Supplemental/PlatformQualification.md): 324/324.

## Core profile executions

| Core profile | Release | Sanitizer | Coverage | Total | Accepted attempt / artifact |
|---|---:|---:|---:|---:|---|
| linux-aarch64-clang-neon | 18 | 18 | — | 36/36 | 1 · [17381659299](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-aarch64-clang-neon-50665139699-1.zip) |
| linux-aarch64-gcc-neon | 18 | 18 | 18 | 54/54 | 1 · [17381737984](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-aarch64-gcc-neon-50665139699-1.zip) |
| linux-x86_64-clang-avx2 | 18 | 18 | — | 36/36 | 1 · [17381743008](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-avx2-50665139699-1.zip) |
| linux-x86_64-clang-avx512 | 18 | 18 | — | 36/36 | 2 · [17384327903](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-avx512-50665139699-2.zip) |
| linux-x86_64-clang-baseline | 18 | 18 | — | 36/36 | 1 · [17381981614](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-baseline-50665139699-1.zip) |
| linux-x86_64-gcc-avx2 | 18 | 18 | 18 | 54/54 | 1 · [17381364182](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-gcc-avx2-50665139699-1.zip) |
| linux-x86_64-gcc-avx512 | 18 | 18 | 18 | 54/54 | 1 · [17381099247](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-gcc-avx512-50665139699-1.zip) |
| windows-x86_64-msvc-avx2 | 18 | 18 | — | 36/36 | 1 · [17381542957](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-avx2-50665139699-1.zip) |
| windows-x86_64-msvc-avx512 | 18 | 18 | — | 36/36 | 3 · [17383943887](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-avx512-50665139699-3.zip) |
| windows-x86_64-msvc-baseline | 18 | 18 | — | 36/36 | 1 · [17380759967](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-baseline-50665139699-1.zip) |
| **Total** | **180** | **180** | **54** | **414/414** | **10 profiles** |

The ZIPs above retain compiler configuration, source and fixture identities, structured results, group logs, binary identities and manifests. The [platform qualification](../../Keccak/Results/Supplemental/PlatformQualification.md) identifies the eight additional workflow artifacts and verified digests. The [shared archive index](../../Keccak/Results/Supplemental/archive-index.json) preserves the complete core execution provenance.

## Historical QSA-01E execution index

47 stable IDs resolve to 67 indexed executions, including controls. Historical results and raw execution statuses retain their exact original labels.

| Test discipline or group | Indexed records | Detailed execution table |
|---|---:|---|
| binary | 1 | [Open execution table](Executions-binary.md) |
| binsec | 11 | [Open execution table](Executions-binsec.md) |
| cbmc | 9 | [Open execution table](Executions-cbmc.md) |
| coverage | 1 | [Open execution table](Executions-coverage.md) |
| functional | 36 | [Open execution table](Executions-functional.md) |
| timing | 9 | [Open execution table](Executions-timing.md) |

## Evidence integrity

[Shared supplemental evidence](../../Keccak/Results/Supplemental/README.md) · [Supplemental manifest](../../Keccak/Results/Supplemental/SHA256SUMS) · [Original historical manifest](../../Keccak/Results/Primary/QSA-01E/SHA256SUMS) · [Master manifest](../../../SHA256SUMS)
