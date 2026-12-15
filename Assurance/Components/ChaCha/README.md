# ChaCha cryptographic assurance and verification evidence

**Campaign:** QSA-16 | **Disposition:** scoped execution evidence retained; full acceptance held.

[QSC assurance overview](../../README.md) | [Machine-readable results](Results/results.json) | [Test index](Results/README.md) | [Primary archives](Results/artifacts.json) | [Technical assessment](Analysis/README.md) | [Design basis](Design/README.md)

## Technology and qualification scope

ChaCha stream, legacy and RFC 8439 key profiles, Poly1305 and authenticated record processing; tested native, timing, dynamic and bounded formal configurations.

Source: [8d2ed568276a8009cf4bea8181640ee149c71a46](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46). Executed assurance revision: [f81cb304d64678a080aab9c2e701096a9c87d572](https://github.com/QRCS-CORP/QSC/commit/f81cb304d64678a080aab9c2e701096a9c87d572). [Original workflow run](https://github.com/QRCS-CORP/QSC/actions/runs/49215961666).

## Recorded results

| Measurement | Outcome |
|---|---:|
| Successful jobs | 29 |
| Intended jobs | 29 |
| Primary archives | 31 |
| Current archives | 29 |
| Superseded archives | 2 |
| Github digest matches | 31 |
| Internal manifest entries verified | 732 |
| Stable test ids | 34 |
| Indexed execution records | 391 |
| Timing target profile executions | 21 |
| Maximum recorded target absolute t | 2.9357598186927154 |
| Selected formal target executions | 6 |

Individual [test records](Results/README.md) preserve the original observations, exact profiles and archive members. Controls and superseded attempts remain distinct from current target outcomes.

## Technical security assessment

The standardized 256-bit ChaCha20-Poly1305 construction uses RFC 8439 as its design basis. The 128-bit legacy profile is a distinct compatibility construction. Preserve nonce uniqueness, counter bounds and one-time Poly1305 key requirements. Reference, lifecycle, timing and selected formal results do not establish unrestricted API or all-backend constant-time guarantees. Expanded standards vectors, semantic review and dependency reconciliation remain acceptance obligations.

## Reproduction and applicability

Use the [immutable workflow](https://github.com/QRCS-CORP/QSC/blob/f81cb304d64678a080aab9c2e701096a9c87d572/.github/workflows/assurance-chacha-poly1305.yml) and its original source, harnesses, configurations and toolchain. [Applicability](Results/applicability.json) and [dependency register](Results/dependency-map.json) delimit the claims. [SHA-256 manifest](SHA256SUMS) covers this component delivery.
