# QMAC cryptographic assurance and verification evidence

**Campaign:** QSA-05C | **Disposition:** scoped execution evidence retained; full acceptance held.

[QSC assurance overview](../../README.md) | [Machine-readable results](Results/results.json) | [Test index](Results/README.md) | [Primary archives](Results/artifacts.json) | [Technical assessment](Analysis/README.md) | [Design basis](Design/README.md)

## Technology and qualification scope

QMAC 256-bit field multiplication and full-width tags, cSHAKE256-derived subkeys, framing, native scalar and accelerated paths and selected scalar formal targets.

Source: [8d2ed568276a8009cf4bea8181640ee149c71a46](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46). Executed assurance revision: [fd40722c5a0a4ca3cd10813a0e35e19ec2455133](https://github.com/QRCS-CORP/QSC/commit/fd40722c5a0a4ca3cd10813a0e35e19ec2455133). [Original workflow run](https://github.com/QRCS-CORP/QSC/actions/runs/49204590042).

## Recorded results

| Measurement | Outcome |
|---|---:|
| Successful jobs | 28 |
| Intended jobs | 28 |
| Primary archives | 28 |
| Current archives | 28 |
| Superseded archives | 0 |
| Github digest matches | 28 |
| Internal manifest entries verified | 554 |
| Stable test ids | 21 |
| Indexed execution records | 119 |
| Timing target profile executions | 6 |
| Maximum recorded target absolute t | 3.2821273398093886 |
| Selected formal target executions | 4 |

Individual [test records](Results/README.md) preserve the original observations, exact profiles and archive members. Controls and superseded attempts remain distinct from current target outcomes.

## Technical security assessment

The independent field model establishes irreducibility of the specified modulus and verifies the linear fold model in its mathematical scope. This is separate from native implementation equivalence and the full MAC security argument. The polynomial-root argument depends on the specified framing, key derivation, nonce discipline and verification assumptions. Formal-paper reconciliation, complete semantic review and upstream dependency acceptance remain open.

## Reproduction and applicability

Use the [immutable workflow](https://github.com/QRCS-CORP/QSC/blob/fd40722c5a0a4ca3cd10813a0e35e19ec2455133/.github/workflows/assurance-qmac.yml) and its original source, harnesses, configurations and toolchain. [Applicability](Results/applicability.json) and [dependency register](Results/dependency-map.json) delimit the claims. [SHA-256 manifest](SHA256SUMS) covers this component delivery.
