# SCB cryptographic assurance and verification evidence

**Campaign:** QSA-05B | **Disposition:** scoped execution evidence retained; full acceptance held.

[QSC assurance overview](../../README.md) | [Machine-readable results](Results/results.json) | [Test index](Results/README.md) | [Primary archives](Results/artifacts.json) | [Technical assessment](Analysis/README.md) | [Design basis](Design/README.md)

## Qualification summary

SCB cost-based key derivation and generation: 30/30 shared campaign jobs successful; retained scoped evidence. Evaluated scope: SCB-256 and SCB-512 cost-based KDF and stateful generation; independent references, lifecycle, bounded allocation, public cost model and selected scalar verification.

| Measurement | Outcome |
|---|---:|
| Successful jobs | 30 |
| Intended jobs | 30 |
| Primary archives | 32 |
| Current archives | 31 |
| Superseded archives | 1 |
| Github digest matches | 32 |
| Internal manifest entries verified | 607 |
| Stable test ids | 26 |
| Indexed execution records | 184 |
| Timing target profile executions | 20 |
| Maximum recorded target absolute t | 3.943008419827148 |
| Selected formal target executions | 3 |

Individual [test records](Results/README.md) preserve the original observations, exact profiles and archive members. Controls and superseded attempts remain distinct from current target outcomes.

## 1. Technology and implementation

SCB-256 and SCB-512 provide cost-configurable key derivation and stateful generation. Qualification considers output agreement, lifecycle and resource-cost behavior.

SCB-256 and SCB-512 cost-based KDF and stateful generation; independent references, lifecycle, bounded allocation, public cost model and selected scalar verification.

Source: [8d2ed568276a8009cf4bea8181640ee149c71a46](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46). Executed assurance revision: [4cfb9f39ff06a326bd16cec7f8c167a167b06d47](https://github.com/QRCS-CORP/QSC/commit/4cfb9f39ff06a326bd16cec7f8c167a167b06d47). [Original workflow run](https://github.com/QRCS-CORP/QSC/actions/runs/49195386038).

## 2. Test methodology and acceptance criteria

Independent references, state and allocation contracts, cost-model recomputation, timing screens, selected scalar bounded and relational checks, dynamic and performance records.

Individual records distinguish completed observations, expected controls and separately held analytical dispositions.

## 3. Execution environment

Recorded successful job labels include `clang-arm-scalar`, `gcc-scalar`, `clang-avx2`, `clang-avx512`, `gcc-arm`, `msvc-scalar`, `clang-scalar`, `clang-arm`, `clang-avx`, `gcc-arm-scalar`, `gcc-avx2`, `design`, `preflight`, `gcc-avx512`, `cbmc`, `binsec`. The [execution register](Results/README.md) locates precise settings and revisions.

## 4. Results by discipline

The current named-group register records 104 passing group executions. Dynamic records marked executed and review pending are retained separately from verified formal targets.

| Test ID | Indexed executions | Recorded outcomes (all attempts) |
|---|---|---|
| [QSA-SCB-BINSEC-001](Results/Tests/QSA-SCB-BINSEC-001.json) | 1 | Verified: 1 |
| [QSA-SCB-BINSEC-002](Results/Tests/QSA-SCB-BINSEC-002.json) | 1 | Verified: 1 |
| [QSA-SCB-BMC-001](Results/Tests/QSA-SCB-BMC-001.json) | 1 | Verified: 1 |
| [QSA-SCB-CT-001](Results/Tests/QSA-SCB-CT-001.json) | 5 | No timing difference detected: 5 |
| [QSA-SCB-CT-002](Results/Tests/QSA-SCB-CT-002.json) | 5 | No timing difference detected: 5 |
| [QSA-SCB-CT-003](Results/Tests/QSA-SCB-CT-003.json) | 5 | No difference detected (reduced sample): 5 |
| [QSA-SCB-CT-004](Results/Tests/QSA-SCB-CT-004.json) | 5 | No difference detected (reduced sample): 5 |
| [QSA-SCB-DES-001](Results/Tests/QSA-SCB-DES-001.json) | 1 | recomputed: 1 |
| [QSA-SCB-FUNC-001](Results/Tests/QSA-SCB-FUNC-001.json) | 26 | PASS: 26 |
| [QSA-SCB-FUNC-002](Results/Tests/QSA-SCB-FUNC-002.json) | 26 | PASS: 26 |
| [QSA-SCB-FUNC-003](Results/Tests/QSA-SCB-FUNC-003.json) | 26 | PASS: 26 |
| [QSA-SCB-FUZZ-001](Results/Tests/QSA-SCB-FUZZ-001.json) | 1 | Executed; review pending: 1 |
| [QSA-SCB-MEM-001](Results/Tests/QSA-SCB-MEM-001.json) | 1 | Executed; review pending: 1 |
| [QSA-SCB-MEM-002](Results/Tests/QSA-SCB-MEM-002.json) | 1 | Executed; review pending: 1 |
| [QSA-SCB-MEM-003](Results/Tests/QSA-SCB-MEM-003.json) | 1 | Executed; review pending: 1 |
| [QSA-SCB-MEM-004](Results/Tests/QSA-SCB-MEM-004.json) | 1 | Executed; review pending: 1 |
| [QSA-SCB-STATE-001](Results/Tests/QSA-SCB-STATE-001.json) | 26 | PASS: 26 |
| [QSA-SCB-THREAD-001](Results/Tests/QSA-SCB-THREAD-001.json) | 1 | Executed; review pending: 1 |

### Timing and selected verification

| Target label | Executions | Samples | Maximum absolute t | Recorded disposition |
| --- | --- | --- | --- | --- |
| scb256 initialize update | 5 | 5,248,845 | 3.379309 | no timing difference detected |
| scb512 initialize update | 5 | 5,248,845 | 3.943008 | no timing difference detected |
| scb256 generate 1MiB | 5 | 54,395 | 1.517249 | reduced sample nondetection |
| scb512 generate 1MiB | 5 | 54,395 | 2.013412 | reduced sample nondetection |

| Verification target | Result | Successful / recorded properties |
| --- | --- | --- |
| QSA-SCB-BMC-001 | verified | 5330/5330 |
| QSA-SCB-BINSEC-001 | verified | Relational/selected model |
| QSA-SCB-BINSEC-002 | verified | Relational/selected model |

The measured target outcomes are separate from synthetic measurement controls; the registered models and sample conditions delimit their interpretation.

## 5. Technical assessment

The independent cost model recomputes public workspace and index arithmetic over the specified cost range and both size_t widths. The selected scalar relational models concern initialization/update, not the full generation workspace. The configured workspace and repeated absorption are concrete resource-cost properties, not a proven time-memory tradeoff lower bound. Formal-paper reconciliation, full-workspace and semantic review, and dependency acceptance remain open.

## 6. Evidence and reproduction

Use the [immutable workflow](https://github.com/QRCS-CORP/QSC/blob/4cfb9f39ff06a326bd16cec7f8c167a167b06d47/.github/workflows/assurance-scb.yml) and its original source, harnesses, configurations and toolchain. [Applicability](Results/applicability.json) and [dependency register](Results/dependency-map.json) delimit the claims. [SHA-256 manifest](SHA256SUMS) covers this component delivery.

| Resource | Content |
| --- | --- |
| [Execution evidence](Results/README.md) | Stable test records and runner provenance |
| [Technical assessment](Analysis/README.md) | Assessment and acceptance disposition |
| [Structured results](Results/results.json) | Machine-readable outcomes |
| [Claims](Results/claims.json) | Evidence-backed claims |
| [Coverage](Results/coverage.json) | Measured coverage scope |
| [Applicability](Results/applicability.json) | Qualified scope and conditions |
| [Primary evidence](Results/artifacts.json) | Original artifacts and provenance |
| [Dependencies](Results/dependency-map.json) | Dependency conditions and identity |
| [Component manifest](SHA256SUMS) | Component integrity |
| [Global manifest](../../SHA256SUMS) | Assurance integrity |
