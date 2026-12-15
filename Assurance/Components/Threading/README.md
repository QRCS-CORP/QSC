# Asynchronous execution and threading assurance and verification evidence

**Campaign:** QSA-14A | **Disposition:** scoped execution evidence retained; full acceptance held.

[QSC assurance overview](../../README.md) | [Results](Results/results.json) | [Test index](Results/README.md) | [Primary archives](Results/artifacts.json) | [Technical assessment](Analysis/README.md)

## Qualification scope

Remediated event source: [95da7e6a5e56605517c387ffa4cd82b941939cd4](https://github.com/QRCS-CORP/QSC/commit/95da7e6a5e56605517c387ffa4cd82b941939cd4). Seven regression targets passed on the repaired blob.
async, event, threadpool, mutex and joined task contracts.

Original source: [4889ff080750cbbe490b18253040201a38863736](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Executed revisions and exact artifact profiles are retained in the result register.

## Recorded results

| Measurement | Outcome |
|---|---:|
| Initial targets passed | 8 |
| Supplemental targets passed | 7 |
| Successful targets | 15 |
| Primary archives | 23 |
| Current archives | 15 |
| Superseded archives | 8 |
| Github digest matches | 23 |
| Internal manifest entries verified | 0 |
| Stable test ids | 13 |
| Indexed execution records | 133 |

## Technical assessment

- All seven remediated supplemental jobs passed; original Debug assertion reproduced and retained as historical evidence. Debug event tests, TSan and ASan/UBSan logs verified.
- Original failed coverage run is not counted as valid coverage; corrected event.c has a different executable-line denominator.
- Existing offline CAVP workflow automatically triggered by the source edit (run 49465618634); not counted in the supplemental matrix.

## Applicability and reproduction

See [coverage](Results/coverage.json), [applicability](Results/applicability.json), [dependencies](Results/dependency-map.json), [claims](Results/claims.json), and [SHA-256 manifest](SHA256SUMS).
Original and superseded attempts are retained separately. No physical-device or blanket API, timing, or transitive security claim is inferred.

Executed workflow definitions:
- [assurance-qsa-14a-threading.yml](https://github.com/QRCS-CORP/QSC/blob/eeb97b0a0eca205c946b9e553ff3b14d1cfd12f8/.github/workflows/assurance-qsa-14a-threading.yml)
- [assurance-qsa-14a-supplemental.yml](https://github.com/QRCS-CORP/QSC/blob/eeb97b0a0eca205c946b9e553ff3b14d1cfd12f8/.github/workflows/assurance-qsa-14a-supplemental.yml)
