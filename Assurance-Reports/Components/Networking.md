# Network addresses, sockets and readiness

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/Networking/Results/README.md) · [Results](../../Assurance/Components/Networking/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**QSC passed the IPv4 and IPv6 representation checks and demonstrated that the caller can close a borrowed socket after a failed listen operation.** Windows also completed the idle I/O completion port wake and destruction checks.

A socket can belong to the caller even when a library operation uses it. The tests examined address handling and which party must close a borrowed socket after a failed listen.

[Qualification decision](../../Assurance/qualification-status.json#L762) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

The tested interfaces convert network addresses, support local transport, wake readiness waits and manage caller-owned sockets. The Windows completion port cases cover the idle state.

| QSA-14B | Evaluated configuration |
|---|---|
| Revisions | Production [4889ff08](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736) · Workflow files [1a70b213](https://github.com/QRCS-CORP/QSC/commit/1a70b213ad3257905e515be9e7ea5e368328fc03) |
| Platforms and builds | The baseline matrix included Ubuntu 24.04 with GCC and Clang, Windows Server 2022 with MSVC and macOS 15 with Apple Clang. The Linux thread instrumentation workload covered address handling. |

## 2. How the review evaluated the implementation

The review traced descriptor ownership through the low-level listen call and exercised caller cleanup after failure. This determines who must close the socket when the operation returns an error.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Qualification targets | All eight initial and fourteen supplemental targets passed. |
| Address conversion | [QSA-14B-ipv4_conversion](../../Assurance/Components/Networking/Results/Tests/QSA-14B-ipv4_conversion.json) and [QSA-14B-ipv6_conversion](../../Assurance/Components/Networking/Results/Tests/QSA-14B-ipv6_conversion.json) each passed in eight current observations. |
| Socket cleanup | Windows and macOS completed the caller cleanup cases. The low-level listen operation borrowed the existing socket and acquired no additional descriptor. |
| Readiness | The Windows idle completion port and POSIX wakeup checks passed. The POSIX helper joined the launched thread before returning, so the check did not demonstrate simultaneous waiting and wakeup. |

## 4. Final technical security assessment

The low-level ownership result gives the caller a clear cleanup duty after a failed listen. The evidence supports local transport and the tested readiness transitions, with separate obligations for concurrent socket use.

Review remains open for Linux eventfd read errors and interruptions, blocking wrapper cleanup, concurrent wait and wake operations, socket lifetime and Windows overlapped I/O cancellation. The eventfd diagnostic remains unconfirmed as a runtime defect. Client, server and network utility fault paths need further coverage.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/Networking/README.md) · [Technical analysis](../../Assurance/Components/Networking/Analysis/README.md) · [Coverage](../../Assurance/Components/Networking/Results/coverage.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/Networking/Results/README.md) · [Results](../../Assurance/Components/Networking/Results/results.json) · [Artifact register](../../Assurance/Components/Networking/Results/artifacts.json) |
| Which conclusions apply? | [Claims](../../Assurance/Components/Networking/Results/claims.json) · [Method applicability](../../Assurance/Components/Networking/Results/applicability.json) · [Dependencies](../../Assurance/Components/Networking/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
