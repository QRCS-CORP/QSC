# Collections, files and system services

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/SystemUtilities/Results/README.md) · [Results](../../Assurance/Components/SystemUtilities/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**The array, list, queue and sorting checks passed across the initial matrix.** Supplemental checks confirmed collection operations and the handling of local files, folders and time values.

Collections and sorting routines manage the order and lifetime of data used by an application. The checks followed items as the caller inserted, located, removed and released them.

[Qualification decision](../../Assurance/qualification-status.json#L708) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

The interfaces cover arrays, collections, lists, queues, sorting, strings, local storage, console and system services, timestamps and timers.

| QSA-13B | Evaluated configuration |
|---|---|
| Revisions | Production [4889ff08](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736) · Workflow files [6004501a](https://github.com/QRCS-CORP/QSC/commit/6004501a7c7e1f299b379d0718a663ae3ef0d2f6) |
| Platforms and builds | Baseline builds ran on Ubuntu 24.04 with GCC and Clang, Windows Server 2022 with MSVC and macOS 15 with Apple Clang. Linux also supplied the instrumented, static analysis and coverage records. |

## 2. How the review evaluated the implementation

The supplemental workload exercised lookup and removal in collections and followed files and directories through their lifecycle. Separate coverage measurements show which previously unmeasured modules those operations reached.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Qualification targets | All seven initial and six supplemental targets passed. |
| Ordering and conversion | The [QSA-13B-sort_model](../../Assurance/Components/SystemUtilities/Results/Tests/QSA-13B-sort_model.json) and [QSA-13B-decimal_bounds](../../Assurance/Components/SystemUtilities/Results/Tests/QSA-13B-decimal_bounds.json) checks each passed in seven current observations. The first-in, first-out queue case also passed. |
| Initial workload | The Linux coverage run reached 73.97% of executable lines in arrayutils and 71.76% in queue. |
| Supplemental workload | The additional harness reached 50.86% of executable lines in collection, 43.59% in timestamp and 14.06% in fileutils. |

## 4. Final technical security assessment

The measured operations support the expected ordering, lookup, removal and resource handling on the selected systems. Separate coverage records help identify which module paths each workload exercised without counting overlapping lines twice.

The Windows native run supplies functional evidence. Linux coverage did not measure Windows utility functions. Remaining work covers Windows-specific contracts, unmeasured public functions, allocation failures and resource cleanup on error.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/SystemUtilities/README.md) · [Technical analysis](../../Assurance/Components/SystemUtilities/Analysis/README.md) · [Coverage](../../Assurance/Components/SystemUtilities/Results/coverage.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/SystemUtilities/Results/README.md) · [Results](../../Assurance/Components/SystemUtilities/Results/results.json) · [Artifact register](../../Assurance/Components/SystemUtilities/Results/artifacts.json) |
| Which conclusions apply? | [Claims](../../Assurance/Components/SystemUtilities/Results/claims.json) · [Method applicability](../../Assurance/Components/SystemUtilities/Results/applicability.json) · [Dependencies](../../Assurance/Components/SystemUtilities/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
