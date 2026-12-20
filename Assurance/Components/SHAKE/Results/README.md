# SHAKE extendable-output functions — execution and primary evidence index

[Component report](../README.md) · [Structured results](results.json) · [Supplemental qualification](supplemental-qualification.json) · [Analysis](../Analysis/README.md)

**Accepted corrected hosted result:** 414/414 named group executions across ten core profiles. [50665139699](https://github.com/QRCS-CORP/QSC/actions/runs/50665139699).

## Current profile executions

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

Each linked ZIP is the original hosted artifact, with the compiler configuration, source/fixture identities, structured result, group log, binary identities and manifest. The [shared archive index](../../Keccak/Results/Supplemental/archive-index.json) identifies the initial and corrected artifacts, including the three recorded CPU-unavailable attempts and three compile-only MSBuild audits. The [consolidated register](../../Keccak/Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json) identifies accepted, superseded and not-executed observations without pooling them into the accepted count.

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
