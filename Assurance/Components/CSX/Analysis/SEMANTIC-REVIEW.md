# CSX initial retained-release semantic assessment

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

The remaining release profiles, full ARX and Keccak call chains, inlined code, runtime contracts and complete semantic review are not accepted by this initial assessment. The selected BINSEC experiments were still provisioning at the recorded job snapshot.
