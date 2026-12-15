# General utilities and data structures assurance and verification evidence

**Campaign:** QSA-13B | **Disposition:** scoped execution evidence retained; full acceptance held.

[QSC assurance overview](../../README.md) | [Results](Results/results.json) | [Test index](Results/README.md) | [Primary archives](Results/artifacts.json) | [Technical assessment](Analysis/README.md)

## Qualification scope

arrayutils, collection, list, queue, qsort, strings, files, folders, console, system, timestamps and timers.

Original source: [4889ff080750cbbe490b18253040201a38863736](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Executed revisions and exact artifact profiles are retained in the result register.

## Recorded results

| Measurement | Outcome |
|---|---:|
| Initial targets passed | 7 |
| Supplemental targets passed | 6 |
| Successful targets | 13 |
| Primary archives | 14 |
| Current archives | 13 |
| Superseded archives | 1 |
| Github digest matches | 14 |
| Internal manifest entries verified | 0 |
| Stable test ids | 19 |
| Indexed execution records | 100 |

## Technical assessment

- All six supplemental configuration targets passed. The fixture exercises collection index/lookup/removal, strings, local files/folders, calendar and system contracts. No measured Linux winutils functions; coverage is per separate harness, not cumulative.

## Applicability and reproduction

See [coverage](Results/coverage.json), [applicability](Results/applicability.json), [dependencies](Results/dependency-map.json), [claims](Results/claims.json), and [SHA-256 manifest](SHA256SUMS).
Original and superseded attempts are retained separately. No physical-device or blanket API, timing, or transitive security claim is inferred.

Executed workflow definitions:
- [assurance-qsa-13b-system-utilities.yml](https://github.com/QRCS-CORP/QSC/blob/6004501a7c7e1f299b379d0718a663ae3ef0d2f6/.github/workflows/assurance-qsa-13b-system-utilities.yml)
- [assurance-qsa-13b-supplemental.yml](https://github.com/QRCS-CORP/QSC/blob/6004501a7c7e1f299b379d0718a663ae3ef0d2f6/.github/workflows/assurance-qsa-13b-supplemental.yml)
