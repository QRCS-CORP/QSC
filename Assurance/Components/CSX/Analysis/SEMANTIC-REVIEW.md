# CSX retained-release semantic assessment

The reviewed instructions belong to the release binaries identified below. Results from different builds have their own entries in the implementation report.

[Implementation results](../../../../Assurance-Reports/Components/CSX.md) · [Model evidence](../../../../Assurance-Reports/Lean4/CSX.md) · [Original document](https://github.com/QRCS-CORP/QSC/blob/6d9730a3d47d14160602e0859dba90ae35f0c2db/Assurance/Components/CSX/Analysis/SEMANTIC-REVIEW.md)

Source baseline: [023889ab3573c1be6fb4bb340aa5bbe59f4fa407](https://github.com/QRCS-CORP/QSC/commit/023889ab3573c1be6fb4bb340aa5bbe59f4fa407). Original qualification revision: [790011eb05074eb730762c8672cc06242c7370d7](https://github.com/QRCS-CORP/QSC/commit/790011eb05074eb730762c8672cc06242c7370d7). This review uses retained public-fixture binaries without executing them or repeating qualification.

Five archives were independently downloaded and their internal manifests checked: the design archive 16650063565 and release qualification archives 16651080831, 16650613411, 16650512249 and 16650597795. The four release archives retain the binary and exact build/result records. The MSVC archive includes its original release link map, PDB and disassembly; the map was inspected for the three named functions below, not treated as a completed semantic proof.

| Release archive | Profile | Review |
|---:|---|---|
| [16651080831](https://github.com/QRCS-CORP/QSC/actions/runs/49054036048/artifacts/16651080831) | GCC scalar 20 | Complete named comparison and erasure leaf disassembly inspected. |
| [16650613411](https://github.com/QRCS-CORP/QSC/actions/runs/49054036048/artifacts/16650613411) | Clang scalar 20 | Complete named comparison and erasure leaf disassembly inspected. |
| [16650512249](https://github.com/QRCS-CORP/QSC/actions/runs/49054036048/artifacts/16650512249) | GCC AVX-512 20 | Complete named comparison and erasure leaf disassembly inspected. |
| [16650597795](https://github.com/QRCS-CORP/QSC/actions/runs/49054036048/artifacts/16650597795) | MSVC scalar 20 | Original release map resolves transform, comparison and erasure; semantic inspection pending. |

For the three inspected ELF profiles, the comparison leaves accumulate XOR differences with OR reductions. Loop termination and addresses depend on public lengths and indices rather than comparison contents; no content-dependent early return was identified. The erasure leaves retain zero stores with public extent and pointer progression. These are architectural leaf findings, not full transitive noninterference or a guarantee that compiler spills and registers are erased.

The GCC scalar default archive reports 99.62% of 266 source lines, all 80 branches executed, 73.75% of branches taken at least once, and zero reported static warnings. Distinguish line, branch and call coverage.

## Completed expanded leaf review

All 22 original release archives were independently downloaded. The internal manifests and recorded release digests matched. The completed [release provenance inventory](release-inventory.json) records 79,816 ELF instruction-byte rows and 334,990 matching bytes across 20 Linux builds, and original release maps for both MSVC builds.

The subsequent local leaf review checked 1,276 recognized instruction-byte rows and 4,934 bytes across the 44 named comparison and erasure bodies. Eight distinct normalized comparison variants and five erasure variants were identified and inspected. The comparison bodies perform full-length difference accumulation; vector Boolean reductions preserve the same reduction form. Public lengths and pointer progression control branches and addresses in the inspected bodies. The erasure bodies retain zero stores, including the repeated store form in MSVC. See [variant groups](leaf-review.json) and [per-profile evidence](../Results/Tests/QSA-CSX-BINARY-001.json). The earlier four-profile assessment above is a historical snapshot, superseded by this broader scope.

Both selected scalar BINSEC target executions completed successfully with qualified controls. This independently supports the fixed-length harness property, not general transitive noninterference. The complete ARX and Keccak call chains, inlined code, runtime contracts, call-site erasure extents and compiler spill/register disposition remain open.
