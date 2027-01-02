# QSA-16 coordinated qualification preparation

This planning record describes the coordinated checks. The later report counts the shared executions once.

[Implementation results](../../../../Assurance-Reports/Components/ChaCha.md) · [Original document](https://github.com/QRCS-CORP/QSC/blob/6d9730a3d47d14160602e0859dba90ae35f0c2db/Assurance/Components/ChaCha/Configurations/extended-preparation.md)

**Disposition: prepared for hosted preflight; not executed or accepted.** This record supersedes the native-only execution plan. The historical preparation records are retained for provenance.

Source baseline: `8d2ed568276a8009cf4bea8181640ee149c71a46`. The ten inspected component and dependency blobs match the roadmap baseline. The central baseline decision and dependency acceptance remain subject to the roadmap's integration gate. The workflow uses an isolated `assurance/qsa-16-chacha-poly1305` branch and does not modify the production tree, other campaigns, or root assurance catalogue.

## Coordinated job matrix

| Workload | Jobs | Planned scope |
|---|---:|---|
| Preflight and independent oracle reconciliation | 1 | Compile syntax against source headers; compare 165 standard-profile generated records with cryptography/OpenSSL; record library versions |
| Native | 13 | 12 Linux compiler/backend profiles and MSVC scalar; release and instrumented executions, release binary extraction; GCC diagnostics and coverage |
| Timing | 5 | GCC/Clang scalar and GCC AVX/AVX2/AVX-512; fixed versus random synthetic keys, controls, target class counts and raw paired traces |
| Dynamic | 2 | Clang scalar libFuzzer exact-allocation valid record round trip; GCC scalar TSan independent-context serial comparison |
| Performance | 6 | GCC on x86 scalar/AVX/AVX2/AVX-512 and ARM64 scalar/NEON; three operations, two lengths, nine measured samples per workload |
| CBMC | 1 | Three bounded lifecycle contracts and two controls |
| BINSEC | 1 | Three fixed-length scalar operations and two controls |

Total: **29 planned jobs**, not 29 completed results. The independent jobs depend on preflight. The native jobs use the existing seven fixture files, 312 generated cases and three fixed native KAT cases. Counts are planned and not executed.

## Configuration and retention

- Dudect revision `dc269651fb2567e46755cfb2a13d3875592968b5`. Timing: 50,000 requested measurements per batch; at most 22 batches; first batch excluded from the retained trace; >=1,000,000 observations and finite maximum absolute t below 10 for nondetection; controls independently evaluated. Timed operations include initialization and finalization/disposal where applicable. Trace decoding and counts must be reviewed against pinned Dudect behavior before accepting the measurement record. No claim of coverage for tag-comparison timing or ARM timing yet.
- Formal engines: CBMC 6.8.0, BINSEC 0.11.3, Bitwuzla 1.0.6. The existing CSX generic runner is used read-only, exact Git blob `a409a4270c7667d6eb8a50c199902aa36c34f3d3`; this dependency is verified by the preflight. Configuration and targets belong to QSA-16. The bounded contracts concern initialized-state lifecycle, empty-record behavior and erasure, not an arbitrary-length proof of arithmetic, buffer bounds or authentication. The relational model uses fixed public lengths in a dedicated scalar binary, not the entire release matrix. Timeout, unknown and control failure remain non-accepted.
- Fuzzer: deterministic seed 1616, max length 8320, planned 100,000 runs; require actual execution count. Scope is valid synthetic record round trips; malformed-record coverage remains a separate obligation. TSan: four independent workers, 256 transactions each, serial same-implementation reference; no shared-context thread-safety assertion.
- Performance: 64 and 8320 byte messages, 64-operation warm-up, nine samples of 2048 operations, median/min/max MiB/s. Includes initialization and observable output access. No cross-host acceleration claim.
- Compiler patch versions and package dependency versions are captured or remain to be frozen during execution review. All relevant artifacts are retained by the uniquely named workflow; durable release archiving, semantic review and catalogue integration occur only after actual execution.

## Launch and closeout

The archive is a complete repository-relative assurance-only overlay, superseding the native preparation ZIP. Apply it on a clean branch at the stated source revision. Commit all owned files together; the push trigger is restricted to the workflow file on the specified branch. Review the preflight and collective job results before selective reruns. No branch or workflow was created remotely in this preparation delivery.

Remaining obligations: native compilation and runner preflight; expanded RFC Appendix A and pinned Wycheproof vectors; exact-allocation negative and broader lifecycle tests; Windows SIMD and ARM timing; tag comparison/verification timing; full bounded arithmetic and authenticated-output contracts; complete transitive semantic review; design-reference reconciliation and QSA-13A acceptance. These are not marked complete by any prospective successful CI status. This preparation is not the accepted assurance package. No source, harness or workflow was executed locally as cryptographic evidence.
