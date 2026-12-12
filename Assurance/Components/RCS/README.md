# Rijndael Cipher Stream (RCS) | QSA-04 cryptographic assurance

**Status: scoped implementation qualification evidence integrated in the QSC Assurance catalogue; final design acceptance held.**

[QSC Assurance catalogue](../../README.md) · [Machine-readable catalogue](../../index.json) · [RCS test and archive index](Results/README.md). QRCS Corporation, December 2026. RCS is QRCS's authenticated Rijndael-256 cipher stream, developed by John G. Underhill. It combines 256-bit-block counter-mode encryption, cSHAKE-derived round keys and integrated KMAC authentication. RCS-256 and RCS-512 use 32- and 64-byte keys and tags, respectively; both use 32-byte blocks and nonces. Default rounds are 14/21; extended rounds are 22/30. Both use full 24-round KMAC. The compile-time profiles are distinct. The 512-bit cSHAKE/KMAC construction is a QSC extension.

## Source and scope

Production baseline: [6b9f223b84b0614557d4051892786a0fcdbaa914](https://github.com/QRCS-CORP/QSC/commit/6b9f223b84b0614557d4051892786a0fcdbaa914). Qualification covers authenticated operation, caller-owned independent contexts, one-shot and incremental transforms, AAD, exact in-place operation and nonce export. Counter ranges must be disjoint per key and customization; the source specifies a cumulative payload ceiling of UINT64_MAX - 41 bytes per initialization. Non-final decrypted output must be quarantined. See [source](https://github.com/QRCS-CORP/QSC/blob/6b9f223b84b0614557d4051892786a0fcdbaa914/Source/QSC/rcs.c) and [API](https://github.com/QRCS-CORP/QSC/blob/6b9f223b84b0614557d4051892786a0fcdbaa914/Source/QSC/rcs.h).

| Qualification campaign | Successful jobs | Run |
|---|---:|---|
| Consolidated implementation | 31 | [48855734450](https://github.com/QRCS-CORP/QSC/actions/runs/48855734450) |
| Formal and dynamic analysis | 13 | [48726682448](https://github.com/QRCS-CORP/QSC/actions/runs/48726682448) |
| Performance | 8 | [48728017571](https://github.com/QRCS-CORP/QSC/actions/runs/48728017571) |
| Selected qualification | 2 | [48725461410](https://github.com/QRCS-CORP/QSC/actions/runs/48725461410) |
| Targeted closeout | 5 | [49020494824](https://github.com/QRCS-CORP/QSC/actions/runs/49020494824) |

Campaign counts overlap; historical repetitions and the unsupported VAES-512 attempt remain explicitly superseded.

## Recorded qualification

| Metric | Result |
|---|---:|
| Original compiler/backend/round profiles | 26 |
| Release and instrumented executions | 52 |
| Frozen known-answer executions | 1,040 |
| Independent reference records | 2,912 |
| Named functional/state groups | 260 |
| Fuzz executions | 200,000 |
| Independent-context concurrent transactions | 2,048 |
| Target timing observations | 7,998,240 |
| Maximum target absolute t statistic | 4.297904 |
| CBMC target executions | 6 |
| CBMC successful target property-check outcomes | 38,838 |
| BINSEC relational target executions | 4 |
| Reference algebra obligations | 4 |
| Z3 arithmetic/key-slice obligations | 9 |
| Performance profiles | 6 |
| Supplemental negative-path test executions | 8 |
| Supplemental MSVC release-symbol builds | 2 |

GCC, Clang and MSVC builds cover scalar, x86 AES-NI/VAES and ARM crypto paths as recorded in the profile matrix. Independent Python reference fixtures and frozen KATs accompany native functional tests. Sanitizer instrumentation and GCC analyzer results are retained. Dudect target observations did not detect a difference in the recorded scalar experiments; controls qualified. CBMC and BINSEC findings apply only to their recorded harnesses, bounds and runtime models. See the per-test and execution records for exact flags, commands, logs, versions, measured results and performance values. Coverage is a scalar metric, not an all-backend or all-path theorem.

## Performance

Recorded GCC hosted-runner medians for authenticated encryption (MiB/s), with default and extended round profiles kept distinct. These are workload-specific observations, not cross-host hardware rankings.

| Backend | RCS-256 default | RCS-256 extended | RCS-512 default | RCS-512 extended |
|---|---:|---:|---:|---:|
| Scalar | 77.036 | 56.012 | 51.654 | 40.238 |
| AES-NI | 396.384 | 361.862 | 230.104 | 215.609 |
| VAES-256 | 296.465 | 259.766 | 160.475 | 147.663 |
| VAES-512 | 389.822 | 367.635 | 210.555 | 201.781 |
| ARM | 188.102 | 153.095 | 123.418 | 105.618 |
| ARM preconvert | 187.835 | 152.851 | 123.582 | 105.556 |

[256-bit encryption measurements](Results/Tests/QSA-RCS-PERF-256-ENCRYPT.json) · [512-bit encryption measurements](Results/Tests/QSA-RCS-PERF-512-ENCRYPT.json) · [256-bit initialization/disposal measurements](Results/Tests/QSA-RCS-PERF-256-INITIALIZE.json) · [512-bit initialization/disposal measurements](Results/Tests/QSA-RCS-PERF-512-INITIALIZE.json). Raw records provide the compiler, profile, individual samples and binary identities.

## Evidence navigation

* [Primary archives and execution index](Results/README.md), [artifact register](Results/artifacts.json), [supplemental register](Results/supplemental-artifacts.json).
* [Result index](Results/results.json), [individual test records](Results/Tests), [claims](Results/claims.json), [coverage](Results/coverage.json), [applicability](Results/applicability.json), [dependencies](Results/dependency-map.json).
* [Semantic review](Analysis/CLOSEOUT-STATUS.md), [design reconciliation](Design/RECONCILIATION.md), [integrity manifest](SHA256SUMS).
* [Central integration handoff](INTEGRATION-HANDOFF.json).

All archive digests and internal manifests were checked before component publication. The [integration source](https://github.com/QRCS-CORP/QSC/commit/f12f377271481e325e2c2d1a5511e1a521400442) preserves the exact pre-integration component package. Original primary bytes are retained unchanged; compact logs and raw results are directly browsable. The central owner integrates only accepted claims and updates the shared catalogue. No production source or existing qualification harness was altered. The historical design papers are preserved, with revision and author approval outstanding for their current-profile claims.
