# Networking and socket services assurance and verification evidence

**Campaign:** QSA-14B | **Disposition:** scoped execution evidence retained; full acceptance held.

[QSC assurance overview](../../README.md) | [Results](Results/results.json) | [Test index](Results/README.md) | [Primary archives](Results/artifacts.json) | [Technical assessment](Analysis/README.md)

## Qualification scope

IPv4/IPv6 address representation, local transport, readiness wakeup, ownership and idle IOCP.

Original source: [4889ff080750cbbe490b18253040201a38863736](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Executed revisions and exact artifact profiles are retained in the result register.

## Recorded results

| Measurement | Outcome |
|---|---:|
| Initial targets passed | 8 |
| Supplemental targets passed | 14 |
| Successful targets | 22 |
| Primary archives | 31 |
| Current archives | 22 |
| Superseded archives | 9 |
| Github digest matches | 31 |
| Internal manifest entries verified | 0 |
| Stable test ids | 19 |
| Indexed execution records | 141 |

## Technical assessment

- All fourteen distinct configuration targets have a passing result after targeted retry. Windows IPv6, failed listen/caller close and IOCP idle wake/destroy tests passed; AppleClang IPv6 and caller cleanup tests passed.
- GCC qsc_socket_listen descriptor diagnostic is consistent with caller ownership: the const socket is borrowed, the function acquires no new descriptor, and the tested failed-listen caller closes successfully. Scope: low-level listen only; no blanket wrapper-lifetime guarantee.
- Linux eventfd read return-value warning not established as a runtime defect; wakeup contract tested, but interrupted/error read paths are unverified. Existing qsc_async_launch_thread joins before returning, so the POSIX wake fixture does not establish simultaneous wait/wake behaviour.

## Applicability and reproduction

See [coverage](Results/coverage.json), [applicability](Results/applicability.json), [dependencies](Results/dependency-map.json), [claims](Results/claims.json), and [SHA-256 manifest](SHA256SUMS).
Original and superseded attempts are retained separately. No physical-device or blanket API, timing, or transitive security claim is inferred.

Executed workflow definitions:
- [assurance-qsa-14b-networking.yml](https://github.com/QRCS-CORP/QSC/blob/1a70b213ad3257905e515be9e7ea5e368328fc03/.github/workflows/assurance-qsa-14b-networking.yml)
- [assurance-qsa-14b-supplemental.yml](https://github.com/QRCS-CORP/QSC/blob/1a70b213ad3257905e515be9e7ea5e368328fc03/.github/workflows/assurance-qsa-14b-supplemental.yml)
- [assurance-qsa-14b-transport.yml](https://github.com/QRCS-CORP/QSC/blob/1a70b213ad3257905e515be9e7ea5e368328fc03/.github/workflows/assurance-qsa-14b-transport.yml)
