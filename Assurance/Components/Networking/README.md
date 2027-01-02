# Networking and socket services assurance and verification evidence

A socket can belong to the caller even when a library operation uses it. The tests examined address handling and which party must close a borrowed socket after a failed listen.

All 22 targets passed. The recorded IPv4 and IPv6 checks include confirmation that the caller retained the ability to close its borrowed socket. The result covers the tested socket operations. A complete authenticated connection has its own TLS evidence.

[Methods, results and conclusion](../../../Assurance-Reports/Components/Networking.md) · [Qualification decision](../../qualification-status.json#L762)

**Campaign:** QSA-14B | **Disposition:** registered implementation qualification evidence consolidated.

[QSC assurance overview](../../README.md) | [Results](Results/results.json) | [Test index](Results/README.md) | [Primary archives](Results/artifacts.json) | [Technical assessment](Analysis/README.md)

## Qualification summary

Networking and socket services: 8/8 initial and 14/14 supplemental targets passed; scoped evidence retained. Evaluated scope: IPv4/IPv6 address representation, local transport, readiness wakeup, ownership and idle IOCP.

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

## 1. Technology and implementation

Networking provides address representation, socket and readiness services used by higher-level transport interfaces. Qualification evaluates local transport and caller-owned resource lifecycle.

IPv4/IPv6 address representation, local transport, readiness wakeup, ownership and idle IOCP.

Original source: [4889ff080750cbbe490b18253040201a38863736](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Executed revisions and exact artifact profiles are retained in the result register.

## 2. Test methodology and acceptance criteria

IPv4/IPv6 fixtures, local transport, readiness and idle IOCP lifecycle, caller ownership, platform regression and diagnostics.

Individual records identify completed observations, expected controls and the applicable analytical methods.

## 3. Execution environment

Recorded successful job labels include `ubuntu-24.04 / gcc / BASELINE / coverage`, `ubuntu-24.04 / clang / BASELINE / native`, `ubuntu-24.04 / gcc / BASELINE / native`, `ubuntu-24.04 / gcc / BASELINE / static`, `ubuntu-24.04 / gcc / BASELINE / tsan`, `ubuntu-24.04 / gcc / BASELINE / asan-ubsan`, `windows-2022 / msvc / BASELINE / native`, `macos-15 / clang / BASELINE / native`. The [execution register](Results/README.md) locates precise settings and revisions.

## 4. Results by discipline

| Test ID | Current outcomes | All indexed observations |
|---|---|---|
| [QSA-14B-F01](Results/Tests/QSA-14B-F01.json) | PASS: 8 | 9 |
| [QSA-14B-F02](Results/Tests/QSA-14B-F02.json) | PASS: 8 | 9 |
| [QSA-14B-IPV4](Results/Tests/QSA-14B-IPV4.json) | PASS: 8 | 9 |
| [QSA-14B-IPV6](Results/Tests/QSA-14B-IPV6.json) | PASS: 8 | 9 |
| [QSA-14B-S01](Results/Tests/QSA-14B-S01.json) | PASS: 7 | 8 |
| [QSA-14B-S02](Results/Tests/QSA-14B-S02.json) | PASS: 7 | 8 |
| [QSA-14B-S03](Results/Tests/QSA-14B-S03.json) | PASS: 6 | 6 |
| [QSA-14B-TR01](Results/Tests/QSA-14B-TR01.json) | PASS: 7 | 7 |
| [QSA-14B-TR02](Results/Tests/QSA-14B-TR02.json) | PASS: 7 | 7 |
| [QSA-14B-TR03](Results/Tests/QSA-14B-TR03.json) | PASS: 1 | 1 |
| [QSA-14B-core](Results/Tests/QSA-14B-core.json) | Passed: 8 | 9 |
| [QSA-14B-extended](Results/Tests/QSA-14B-extended.json) | Passed: 8 | 9 |
| [QSA-14B-initial](Results/Tests/QSA-14B-initial.json) | Passed: 8 | 9 |
| [QSA-14B-ipv4_conversion](Results/Tests/QSA-14B-ipv4_conversion.json) | PASS: 8 | 9 |
| [QSA-14B-ipv6_conversion](Results/Tests/QSA-14B-ipv6_conversion.json) | PASS: 8 | 9 |
| [QSA-14B-supplemental](Results/Tests/QSA-14B-supplemental.json) | Passed: 7 | 8 |
| [QSA-14B-transport](Results/Tests/QSA-14B-transport.json) | Passed: 7 | 7 |
| [QSA-14B-ubuntu-24.04-gcc-BASELINE-asan-ubsan](Results/Archives/github-actions-artifact-16828114391.zip) | 49433130440 | current |
| [QSA-14B-windows-2022-msvc-BASELINE-native](Results/Archives/github-actions-artifact-16828898872.zip) | 49433130440 | superseded |
| [QSA-14B-ubuntu-24.04-gcc-BASELINE-tsan](Results/Archives/github-actions-artifact-16829578452.zip) | 49433130440 | current |
| [QSA-14B-ubuntu-24.04-gcc-BASELINE-static](Results/Archives/github-actions-artifact-16829692570.zip) | 49433130440 | current |
| [QSA-14B-ubuntu-24.04-clang-BASELINE-native](Results/Archives/github-actions-artifact-16829732477.zip) | 49433130440 | current |
| [QSA-14B-ubuntu-24.04-gcc-BASELINE-native](Results/Archives/github-actions-artifact-16829907242.zip) | 49433130440 | current |
| [QSA-14B-ubuntu-24.04-gcc-BASELINE-coverage](Results/Archives/github-actions-artifact-16830113417.zip) | 49433130440 | current |
| [QSA-14B-macos-15-clang-BASELINE-native](Results/Archives/github-actions-artifact-16832651582.zip) | 49438281709 | current |
| [QSA-14B-windows-2022-msvc-BASELINE-native](Results/Archives/github-actions-artifact-16833030117.zip) | 49438281709 | current |
| [QSA-14B-supplemental-windows-2022-msvc-BASELINE-native](Results/Archives/github-actions-artifact-16838674561.zip) | 49455904228 | superseded |
| [QSA-14B-supplemental-ubuntu-24.04-gcc-BASELINE-coverage](Results/Archives/github-actions-artifact-16839099947.zip) | 49455904228 | superseded |
| [QSA-14B-supplemental-macos-15-clang-BASELINE-native](Results/Archives/github-actions-artifact-16839704720.zip) | 49455904228 | superseded |
| [QSA-14B-supplemental-ubuntu-24.04-gcc-BASELINE-tsan](Results/Archives/github-actions-artifact-16839959397.zip) | 49455904228 | superseded |
| [QSA-14B-supplemental-ubuntu-24.04-gcc-BASELINE-asan-ubsan](Results/Archives/github-actions-artifact-16840217800.zip) | 49455904228 | superseded |
| [QSA-14B-supplemental-ubuntu-24.04-clang-BASELINE-native](Results/Archives/github-actions-artifact-16840467526.zip) | 49455904228 | superseded |
| [QSA-14B-supplemental-ubuntu-24.04-gcc-BASELINE-native](Results/Archives/github-actions-artifact-16840790158.zip) | 49455904228 | superseded |
| [QSA-14B-supplemental-ubuntu-24.04-gcc-BASELINE-native](Results/Archives/github-actions-artifact-16839364332.zip) | 49456340494 | current |
| [QSA-14B-supplemental-macos-15-clang-BASELINE-native](Results/Archives/github-actions-artifact-16840004781.zip) | 49456340494 | current |
| [QSA-14B-supplemental-ubuntu-24.04-gcc-BASELINE-tsan](Results/Archives/github-actions-artifact-16840029295.zip) | 49456340494 | current |
| [QSA-14B-supplemental-windows-2022-msvc-BASELINE-native](Results/Archives/github-actions-artifact-16840591059.zip) | 49456340494 | current |
| [QSA-14B-supplemental-ubuntu-24.04-gcc-BASELINE-coverage](Results/Archives/github-actions-artifact-16840725911.zip) | 49456340494 | current |
| [QSA-14B-supplemental-ubuntu-24.04-clang-BASELINE-native](Results/Archives/github-actions-artifact-16840855596.zip) | 49456340494 | current |
| [QSA-14B-supplemental-ubuntu-24.04-gcc-BASELINE-asan-ubsan](Results/Archives/github-actions-artifact-16840915835.zip) | 49456340494 | current |
| [QSA-14B-transport-ubuntu-24.04-clang-BASELINE-native](Results/Archives/github-actions-artifact-16840059584.zip) | 49456864137 | current |
| [QSA-14B-transport-ubuntu-24.04-gcc-BASELINE-coverage](Results/Archives/github-actions-artifact-16840464079.zip) | 49456864137 | current |
| [QSA-14B-transport-windows-2022-msvc-BASELINE-native](Results/Archives/github-actions-artifact-16841270325.zip) | 49456864137 | superseded |
| [QSA-14B-transport-ubuntu-24.04-gcc-BASELINE-tsan](Results/Archives/github-actions-artifact-16841560634.zip) | 49456864137 | current |
| [QSA-14B-transport-ubuntu-24.04-gcc-BASELINE-asan-ubsan](Results/Archives/github-actions-artifact-16841650783.zip) | 49456864137 | current |
| [QSA-14B-transport-ubuntu-24.04-gcc-BASELINE-native](Results/Archives/github-actions-artifact-16841775088.zip) | 49456864137 | current |
| [QSA-14B-transport-windows-2022-msvc-BASELINE-native](Results/Archives/github-actions-artifact-16843538644.zip) | 49465622724 | current |
| [QSA-14B-transport-macos-15-clang-BASELINE-native](Results/Archives/github-actions-artifact-16844468677.zip) | 49465622724 | current |

### Source coverage

Initial configuration: Linux GCC 13.3.0, Debug, BASELINE.

| Module | Executable lines | Lines executed | Branches reached | Branch outcomes taken |
| --- | --- | --- | --- | --- |
| ipinfo.c | 400 | 36.25% | 28.11% | 16.76% |
| netutils.c | 274 | 0% | 0% | 0% |
| socket.c | Not measured | Not measured | Not measured | Not measured |
| socketbase.c | 871 | 0% | 0% | 0% |
| socketclient.c | 105 | 0% | 0% | 0% |
| socketserver.c | 286 | 0% | 0% | 0% |

Supplemental harnesses retain separate coverage denominators:

| Profile | Module | Lines executed |
| --- | --- | --- |
| GCC Debug IPv4 and wakeup | ipinfo | 0.75% |
| GCC Debug IPv4 and wakeup | netutils | 3.28% |
| GCC Debug IPv4 and wakeup | socket | Not measured |
| GCC Debug IPv4 and wakeup | socketbase | 30.88% |
| GCC Debug IPv4 and wakeup | socketclient | 0% |
| GCC Debug IPv4 and wakeup | socketserver | 0% |
| GCC Debug IPv6 and ownership | ipinfo | 4.5% |
| GCC Debug IPv6 and ownership | netutils | 0% |
| GCC Debug IPv6 and ownership | socket | Not measured |
| GCC Debug IPv6 and ownership | socketbase | 23.42% |
| GCC Debug IPv6 and ownership | socketclient | 0% |
| GCC Debug IPv6 and ownership | socketserver | 0% |

The [coverage register](Results/coverage.json) preserves the original artifact references and measured scope. Separate harness percentages are not aggregated.

## 5. Technical assessment

- All fourteen distinct configuration targets passed. Windows IPv6, failed listen/caller close and IOCP idle wake/destroy tests passed; AppleClang IPv6 and caller cleanup tests passed.
- GCC qsc_socket_listen descriptor diagnostic is consistent with caller ownership: the const socket is borrowed, the function acquires no new descriptor, and the tested failed-listen caller closes successfully. The low-level listen contract preserves caller ownership.
- Linux eventfd read return-value warning not established as a runtime defect; wakeup contract tested, but interrupted/error read paths are unverified. Existing qsc_async_launch_thread joins before returning, so the POSIX wake fixture does not establish simultaneous wait/wake behaviour.

### Remaining acceptance scope

- IOCP overlapped send/receive/cancellation, concurrent wait/wake and socket lifecycle, socketclient/socketserver/netutils residual coverage and fault injection remain open.
- Resolve eventfd fault handling disposition with further targeted review; no unsupported clean-static-analysis claim.

## 6. Evidence and reproduction

See [coverage](Results/coverage.json), [applicability](Results/applicability.json), [dependencies](Results/dependency-map.json), [claims](Results/claims.json), and [SHA-256 manifest](SHA256SUMS).
Original and superseded attempts are retained separately. No physical-device or blanket API, timing, or transitive security claim is inferred.

Executed workflow definitions:
- [assurance-qsa-14b-networking.yml](https://github.com/QRCS-CORP/QSC/blob/1a70b213ad3257905e515be9e7ea5e368328fc03/.github/workflows/assurance-qsa-14b-networking.yml)
- [assurance-qsa-14b-supplemental.yml](https://github.com/QRCS-CORP/QSC/blob/1a70b213ad3257905e515be9e7ea5e368328fc03/.github/workflows/assurance-qsa-14b-supplemental.yml)
- [assurance-qsa-14b-transport.yml](https://github.com/QRCS-CORP/QSC/blob/1a70b213ad3257905e515be9e7ea5e368328fc03/.github/workflows/assurance-qsa-14b-transport.yml)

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
