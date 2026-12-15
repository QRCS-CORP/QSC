# SCB cryptographic assurance and verification evidence

**Campaign:** QSA-05B | **Disposition:** scoped execution evidence retained; full acceptance held.

[QSC assurance overview](../../README.md) | [Machine-readable results](Results/results.json) | [Test index](Results/README.md) | [Primary archives](Results/artifacts.json) | [Technical assessment](Analysis/README.md) | [Design basis](Design/README.md)

## Technology and qualification scope

SCB-256 and SCB-512 cost-based KDF and stateful generation; independent references, lifecycle, bounded allocation, public cost model and selected scalar verification.

Source: [8d2ed568276a8009cf4bea8181640ee149c71a46](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46). Executed assurance revision: [4cfb9f39ff06a326bd16cec7f8c167a167b06d47](https://github.com/QRCS-CORP/QSC/commit/4cfb9f39ff06a326bd16cec7f8c167a167b06d47). [Original workflow run](https://github.com/QRCS-CORP/QSC/actions/runs/49195386038).

## Recorded results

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

## Technical security assessment

The independent cost model recomputes public workspace and index arithmetic over the specified cost range and both size_t widths. The selected scalar relational models concern initialization/update, not the full generation workspace. The configured workspace and repeated absorption are concrete resource-cost properties, not a proven time-memory tradeoff lower bound. Formal-paper reconciliation, full-workspace and semantic review, and dependency acceptance remain open.

## Reproduction and applicability

Use the [immutable workflow](https://github.com/QRCS-CORP/QSC/blob/4cfb9f39ff06a326bd16cec7f8c167a167b06d47/.github/workflows/assurance-scb.yml) and its original source, harnesses, configurations and toolchain. [Applicability](Results/applicability.json) and [dependency register](Results/dependency-map.json) delimit the claims. [SHA-256 manifest](SHA256SUMS) covers this component delivery.
