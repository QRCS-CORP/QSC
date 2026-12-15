# Hardware providers and PKCS#11 assurance and verification evidence

**Campaign:** QSA-14C | **Disposition:** scoped execution evidence retained; full acceptance held.

[QSC assurance overview](../../README.md) | [Results](Results/results.json) | [Test index](Results/README.md) | [Primary archives](Results/artifacts.json) | [Technical assessment](Analysis/README.md)

## Qualification scope

Synthetic provider contracts, PKCS#11 fixtures and SoftHSM, selected TLS signer adapters.

Original source: [4889ff080750cbbe490b18253040201a38863736](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Executed revisions and exact artifact profiles are retained in the result register.

## Recorded results

| Measurement | Outcome |
|---|---:|
| Initial targets passed | 7 |
| Supplemental targets passed | 14 |
| Successful targets | 21 |
| Primary archives | 22 |
| Current archives | 21 |
| Superseded archives | 1 |
| Github digest matches | 22 |
| Internal manifest entries verified | 0 |
| Stable test ids | 240 |
| Indexed execution records | 1402 |

## Technical assessment

- All fourteen jobs passed. GCC and Clang SoftHSM jobs recorded independent OpenSC ECDSA signature validation and separate-session lifecycle checks.
- Provider profile logs report passing synthetic suites; Windows native TPM P-256 explicitly skipped without QSC_TEST_NCRYPT_NAME. The Linux hwtpm coverage denominator is 24 compiled lines; it does not establish native TPM-device coverage.

## Applicability and reproduction

See [coverage](Results/coverage.json), [applicability](Results/applicability.json), [dependencies](Results/dependency-map.json), [claims](Results/claims.json), and [SHA-256 manifest](SHA256SUMS).
Original and superseded attempts are retained separately. No physical-device or blanket API, timing, or transitive security claim is inferred.

Executed workflow definitions:
- [assurance-qsa-14c-hardware-providers.yml](https://github.com/QRCS-CORP/QSC/blob/6b296cc08fb58486cb66a00d8e74638582e22848/.github/workflows/assurance-qsa-14c-hardware-providers.yml)
- [assurance-qsa-14c-supplemental.yml](https://github.com/QRCS-CORP/QSC/blob/6b296cc08fb58486cb66a00d8e74638582e22848/.github/workflows/assurance-qsa-14c-supplemental.yml)
- [assurance-qsa-14c-software-token.yml](https://github.com/QRCS-CORP/QSC/blob/6b296cc08fb58486cb66a00d8e74638582e22848/.github/workflows/assurance-qsa-14c-software-token.yml)
- [assurance-qsa-14c-provider-profiles.yml](https://github.com/QRCS-CORP/QSC/blob/6b296cc08fb58486cb66a00d8e74638582e22848/.github/workflows/assurance-qsa-14c-provider-profiles.yml)
