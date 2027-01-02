# KMAC and KMACXOF message authentication — execution and primary evidence index

Known answers and independent comparisons covered the tested tag and extended-output interfaces. All 820 hosted group executions passed. The 820 groups belong to the Keccak total. The report identifies the standard variants and the separate QRCS extensions.

[Read the KMAC assessment](../../../../Assurance-Reports/Components/KMAC.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L239)

[Component report](../README.md) · [Structured results](results.json) · [Supplemental qualification](supplemental-qualification.json) · [Analysis](../Analysis/README.md)

**Hosted qualification:** 820/820 named group executions across eighteen profiles. Core: 460/460; [additional platform qualification](../../Keccak/Results/Supplemental/PlatformQualification.md): 360/360.

## Core profile executions

| Core profile | Release | Sanitizer | Coverage | Total | Accepted attempt / artifact |
|---|---:|---:|---:|---:|---|
| linux-aarch64-clang-neon | 20 | 20 | — | 40/40 | 1 · [17381659299](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-aarch64-clang-neon-50665139699-1.zip) |
| linux-aarch64-gcc-neon | 20 | 20 | 20 | 60/60 | 1 · [17381737984](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-aarch64-gcc-neon-50665139699-1.zip) |
| linux-x86_64-clang-avx2 | 20 | 20 | — | 40/40 | 1 · [17381743008](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-avx2-50665139699-1.zip) |
| linux-x86_64-clang-avx512 | 20 | 20 | — | 40/40 | 2 · [17384327903](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-avx512-50665139699-2.zip) |
| linux-x86_64-clang-baseline | 20 | 20 | — | 40/40 | 1 · [17381981614](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-clang-baseline-50665139699-1.zip) |
| linux-x86_64-gcc-avx2 | 20 | 20 | 20 | 60/60 | 1 · [17381364182](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-gcc-avx2-50665139699-1.zip) |
| linux-x86_64-gcc-avx512 | 20 | 20 | 20 | 60/60 | 1 · [17381099247](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-linux-x86_64-gcc-avx512-50665139699-1.zip) |
| windows-x86_64-msvc-avx2 | 20 | 20 | — | 40/40 | 1 · [17381542957](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-avx2-50665139699-1.zip) |
| windows-x86_64-msvc-avx512 | 20 | 20 | — | 40/40 | 3 · [17383943887](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-avx512-50665139699-3.zip) |
| windows-x86_64-msvc-baseline | 20 | 20 | — | 40/40 | 1 · [17380759967](../../Keccak/Results/Supplemental/Archives/50665139699/keccak-windows-x86_64-msvc-baseline-50665139699-1.zip) |
| **Total** | **200** | **200** | **60** | **460/460** | **10 profiles** |

The ZIPs above retain compiler configuration, source and fixture identities, structured results, group logs, binary identities and manifests. The [platform qualification](../../Keccak/Results/Supplemental/PlatformQualification.md) identifies the eight additional workflow artifacts and verified digests. The [shared archive index](../../Keccak/Results/Supplemental/archive-index.json) preserves the complete core execution provenance.

## Historical QSA-01E execution index

52 stable IDs resolve to 74 indexed executions, including controls. Historical results and raw execution statuses retain their exact original labels.

| Test discipline or group | Indexed records | Detailed execution table |
|---|---:|---|
| binary | 1 | [Open execution table](Executions-binary.md) |
| binsec | 12 | [Open execution table](Executions-binsec.md) |
| cbmc | 10 | [Open execution table](Executions-cbmc.md) |
| coverage | 1 | [Open execution table](Executions-coverage.md) |
| functional | 40 | [Open execution table](Executions-functional.md) |
| timing | 10 | [Open execution table](Executions-timing.md) |

## Evidence integrity

[Shared supplemental evidence](../../Keccak/Results/Supplemental/README.md) · [Supplemental manifest](../../Keccak/Results/Supplemental/SHA256SUMS) · [Original historical manifest](../../Keccak/Results/Primary/QSA-01E/SHA256SUMS) · [Master manifest](../../../SHA256SUMS)
