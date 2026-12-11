# QSA-01E: Keccak-family implementation assurance

**QSC source revision:** `9f152147ba5cec62b443753dad9df3e1886da880`  
**Qualification configuration:** GCC 14.2.0, Linux x86-64 scalar  
**Publication:** QRCS approval pending

The registered qualification campaigns for the Keccak permutation, SHA-3, SHAKE, cSHAKE, KMAC and KMACXOF have completed successfully. The evidence binds independent reference comparisons, memory and undefined-behavior instrumentation, source coverage, static analysis, optimized machine-code inventories, fixed-versus-random timing measurements, bounded C-model verification and relational binary verification to the specified source revision.

| Component | Named groups per build | Executed cases, both builds | Selected lines | Raw branches | Timing targets | C-model targets | Binary targets |
|---|---:|---:|---:|---:|---:|---:|---:|
| SHA3 | 12 | 534 | 2477/2480 | 76/130 | 4 | 4 | 2 |
| SHAKE | 18 | 4704 | 285/286 | 246/428 | 7 | 7 | 7 |
| CSHAKE | 9 | 18228 | 132/132 | 119/174 | 6 | 6 | 6 |
| KMAC | 20 | 11092 | 336/339 | 385/732 | 8 | 8 | 8 |
| Total registered campaigns | 59 | 34558 | See component records | See component records | 25 | 25 | 23 |

The counts are test-case executions, rather than unique vectors or independent functions. Component coverage overlaps; no combined source-coverage percentage is asserted. The 25 timing targets retain 999,780 accepted uncropped observations each. All target statistics were below the registered detection threshold of 10. Key contents vary in KMAC timing tests; other campaigns use fixed-versus-random input fixtures. Qualified positive and negative controls accompany each formal and timing campaign.

## Technical scope

- **SHA3 (01A):** 24-round compact and unrolled Keccak-f[1600], SHA3-256/512, QSC SHA3-128 extension.
- **SHAKE (01B):** SHAKE128/256, QSC SHAKE512 extension; one-shot, block, incremental and scalar x4/x8.
- **CSHAKE (01C):** cSHAKE128/256, QSC cSHAKE512 extension; customization, block continuation and documented direct-state update.
- **KMAC (01D):** KMAC128/256 and KMACXOF128/256; QSC 512 extensions; fixed output, incremental, XOF and scalar x4/x8.

SHA3-256/512 and SHAKE128/256 follow FIPS 202. cSHAKE128/256 and KMAC/KMACXOF128/256 follow SP 800-185. The named QRCS extensions and direct-state operation have separate reference contracts. All registered scalar valid-argument functional tests passed. Instrumented runs completed without sanitizer diagnostics. The shared Keccak translation unit's GCC static analysis returned zero diagnostics with qualified controls. The selected-function unexecuted lines belong to alternate high-bit domain paths outside the qualified domain suffixes; raw denominators and remaining public-parameter branches are preserved.

## Machine-code and formal evidence

The release executable inventory and relational verification executables have distinct retained identities. CBMC 6.8.0 verifies the registered allocated-buffer and fixed-public-length contracts, arithmetic, state invariants and unwinding obligations. BINSEC 0.11.3 verifies secret-independent control flow and memory addresses for the registered binary entry-to-halt models. The runtime profiles, including the initialized x86-64 TLS guard and applicable static-library dispatch configuration, are retained with each binary campaign. The exact SHAKE and KMAC target unions contain complementary accepted results from separate runs; cSHAKE has one complete accepted campaign.

The artifact index identifies every accepted campaign, its source and assurance commit, checksums, result record, executable identities and target IDs. The archive gate independently validates the accepted result sets and checksums and preserves the exact reproduction inputs. The machine-code inventories remain available for instruction-level inspection; relational results apply to their stated executables and entry points.

## Evidence access

- [Machine-readable acceptance register](manifest.json)
- [SHA-3](../SHA3/Evidence/README.md)
- [SHAKE](../SHAKE/Evidence/README.md)
- [cSHAKE](../CSHAKE/Evidence/README.md)
- [KMAC](../KMAC/Evidence/README.md)

The archive includes only accepted campaign artifacts. Positive controls are retained as intended verifier qualification tests. Other compiler and ISA profiles are separately qualified. No product publication is authorized by this package.
