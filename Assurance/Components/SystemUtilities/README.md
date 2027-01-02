# General utilities and data structures assurance and verification evidence

Collections and sorting routines manage the order and lifetime of data used by an application. The checks followed items as the caller inserted, located, removed and released them.

The seven initial and six supplemental targets passed. The records distinguish the collection operations from the supporting system services. The measurements cover the selected operations and operating systems. Resource limits still depend on the caller and host.

[Methods, results and conclusion](../../../Assurance-Reports/Components/SystemUtilities.md) · [Qualification decision](../../qualification-status.json#L708)

**Campaign:** QSA-13B | **Disposition:** registered implementation qualification evidence consolidated.

[QSC assurance overview](../../README.md) | [Results](Results/results.json) | [Test index](Results/README.md) | [Primary archives](Results/artifacts.json) | [Technical assessment](Analysis/README.md)

## Qualification summary

General utilities and data structures: 7/7 initial and 6/6 supplemental targets passed; scoped evidence retained. Evaluated scope: arrayutils, collection, list, queue, qsort, strings, files, folders, console, system, timestamps and timers.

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

## 1. Technology and implementation

General utilities support arrays, collections, lists, queues, ordering, strings, portable file and folder operations, system and time services.

arrayutils, collection, list, queue, qsort, strings, files, folders, console, system, timestamps and timers.

Original source: [4889ff080750cbbe490b18253040201a38863736](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Executed revisions and exact artifact profiles are retained in the result register.

## 2. Test methodology and acceptance criteria

Initial and supplemental regression, collection and lookup/removal, local file/folder lifecycles and calendar/system contracts; separate instrumented harnesses.

Individual records identify completed observations, expected controls and the applicable analytical methods.

## 3. Execution environment

Recorded successful job labels include `windows-2022 / msvc / BASELINE / native`, `ubuntu-24.04 / gcc / BASELINE / native`, `ubuntu-24.04 / gcc / BASELINE / static`, `ubuntu-24.04 / gcc / BASELINE / coverage`, `ubuntu-24.04 / clang / BASELINE / native`, `ubuntu-24.04 / gcc / BASELINE / asan-ubsan`, `macos-15 / clang / BASELINE / native`. The [execution register](Results/README.md) locates precise settings and revisions.

## 4. Results by discipline

| Test ID | Current outcomes | All indexed observations |
|---|---|---|
| [QSA-13B-ARRAY](Results/Tests/QSA-13B-ARRAY.json) | PASS: 1 | 1 |
| [QSA-13B-DECIMAL](Results/Tests/QSA-13B-DECIMAL.json) | PASS: 1 | 1 |
| [QSA-13B-F01](Results/Tests/QSA-13B-F01.json) | PASS: 7 | 8 |
| [QSA-13B-F02](Results/Tests/QSA-13B-F02.json) | PASS: 7 | 8 |
| [QSA-13B-LIST](Results/Tests/QSA-13B-LIST.json) | PASS: 1 | 1 |
| [QSA-13B-QUEUE](Results/Tests/QSA-13B-QUEUE.json) | PASS: 1 | 1 |
| [QSA-13B-QUEUE_FIFO](Results/Tests/QSA-13B-QUEUE_FIFO.json) | PASS: 1 | 1 |
| [QSA-13B-S01](Results/Tests/QSA-13B-S01.json) | PASS: 6 | 6 |
| [QSA-13B-S02](Results/Tests/QSA-13B-S02.json) | PASS: 6 | 6 |
| [QSA-13B-S03](Results/Tests/QSA-13B-S03.json) | PASS: 6 | 6 |
| [QSA-13B-S04](Results/Tests/QSA-13B-S04.json) | PASS: 6 | 6 |
| [QSA-13B-core](Results/Tests/QSA-13B-core.json) | Passed: 7 | 8 |
| [QSA-13B-decimal_bounds](Results/Tests/QSA-13B-decimal_bounds.json) | PASS: 7 | 8 |
| [QSA-13B-extended-debug](Results/Tests/QSA-13B-extended-debug.json) | Passed: 1 | 1 |
| [QSA-13B-initial](Results/Tests/QSA-13B-initial.json) | Passed: 7 | 8 |
| [QSA-13B-list_selftest](Results/Tests/QSA-13B-list_selftest.json) | PASS: 7 | 8 |
| [QSA-13B-queue_selftest](Results/Tests/QSA-13B-queue_selftest.json) | PASS: 7 | 8 |
| [QSA-13B-sort_model](Results/Tests/QSA-13B-sort_model.json) | PASS: 7 | 8 |
| [QSA-13B-supplemental](Results/Tests/QSA-13B-supplemental.json) | Passed: 6 | 6 |
| [QSA-13B-windows-2022-msvc-BASELINE-native](Results/Archives/github-actions-artifact-16828994616.zip) | 49433114848 | superseded |
| [QSA-13B-ubuntu-24.04-gcc-BASELINE-static](Results/Archives/github-actions-artifact-16830043301.zip) | 49433114848 | current |
| [QSA-13B-ubuntu-24.04-gcc-BASELINE-coverage](Results/Archives/github-actions-artifact-16830108350.zip) | 49433114848 | current |
| [QSA-13B-ubuntu-24.04-gcc-BASELINE-native](Results/Archives/github-actions-artifact-16830118209.zip) | 49433114848 | current |
| [QSA-13B-ubuntu-24.04-gcc-BASELINE-asan-ubsan](Results/Archives/github-actions-artifact-16830238107.zip) | 49433114848 | current |
| [QSA-13B-ubuntu-24.04-clang-BASELINE-native](Results/Archives/github-actions-artifact-16830350258.zip) | 49433114848 | current |
| [QSA-13B-windows-2022-msvc-BASELINE-native](Results/Archives/github-actions-artifact-16831882888.zip) | 49438267596 | current |
| [QSA-13B-macos-15-clang-BASELINE-native](Results/Archives/github-actions-artifact-16833320110.zip) | 49438267596 | current |
| [QSA-13B-supplemental-ubuntu-24.04-gcc-BASELINE-coverage](Results/Archives/github-actions-artifact-16838729291.zip) | 49455789393 | current |
| [QSA-13B-supplemental-ubuntu-24.04-gcc-BASELINE-native](Results/Archives/github-actions-artifact-16839024946.zip) | 49455789393 | current |
| [QSA-13B-supplemental-ubuntu-24.04-clang-BASELINE-native](Results/Archives/github-actions-artifact-16839219905.zip) | 49455789393 | current |
| [QSA-13B-supplemental-windows-2022-msvc-BASELINE-native](Results/Archives/github-actions-artifact-16839774395.zip) | 49455789393 | current |
| [QSA-13B-supplemental-ubuntu-24.04-gcc-BASELINE-asan-ubsan](Results/Archives/github-actions-artifact-16840312345.zip) | 49455789393 | current |
| [QSA-13B-supplemental-macos-15-clang-BASELINE-native](Results/Archives/github-actions-artifact-16841416340.zip) | 49455789393 | current |

### Source coverage

Initial configuration: Linux GCC 13.3.0, Debug, BASELINE.

| Module | Executable lines | Lines executed | Branches reached | Branch outcomes taken |
| --- | --- | --- | --- | --- |
| arrayutils.c | 219 | 73.97% | 83.81% | 48.57% |
| collection.c | 409 | 0% | 0% | 0% |
| list.c | 340 | 45% | 46.54% | 27.99% |
| queue.c | 262 | 71.76% | 75.97% | 44.19% |
| qsort.c | 366 | 16.12% | 19.35% | 15.73% |
| stringutils.c | 454 | 0% | 0% | 0% |
| fileutils.c | 505 | 0% | 0% | 0% |
| folderutils.c | 167 | 0% | 0% | 0% |
| consoleutils.c | 253 | 0% | 0% | 0% |
| sysutils.c | 144 | 0% | 0% | 0% |
| winutils.c | Not measured | Not measured | Not measured | Not measured |
| timestamp.c | 195 | 0% | 0% | 0% |
| timerex.c | 71 | 0% | 0% | 0% |

Supplemental harnesses retain separate coverage denominators:

| Profile | Module | Lines executed |
| --- | --- | --- |
| GCC Debug supplemental | arrayutils | 0% |
| GCC Debug supplemental | collection | 50.86% |
| GCC Debug supplemental | list | 0% |
| GCC Debug supplemental | queue | 0% |
| GCC Debug supplemental | qsort | 0% |
| GCC Debug supplemental | stringutils | 15.86% |
| GCC Debug supplemental | fileutils | 14.06% |
| GCC Debug supplemental | folderutils | 8.38% |
| GCC Debug supplemental | consoleutils | 6.32% |
| GCC Debug supplemental | sysutils | 5.56% |
| GCC Debug supplemental | winutils | Not measured |
| GCC Debug supplemental | timestamp | 43.59% |
| GCC Debug supplemental | timerex | 25.35% |

The [coverage register](Results/coverage.json) preserves the original artifact references and measured scope. Separate harness percentages are not aggregated.

## 5. Technical assessment

- All six supplemental configuration targets passed. The fixture exercises collection index/lookup/removal, strings, local files/folders, calendar and system contracts. No measured Linux winutils functions; coverage is per separate harness, not cumulative.

### Remaining acceptance scope

- Complete public API applicability and residual coverage review, allocation/failure paths and Windows-specific contracts.

## 6. Evidence and reproduction

See [coverage](Results/coverage.json), [applicability](Results/applicability.json), [dependencies](Results/dependency-map.json), [claims](Results/claims.json), and [SHA-256 manifest](SHA256SUMS).
Original and superseded attempts are retained separately. No physical-device or blanket API, timing, or transitive security claim is inferred.

Executed workflow definitions:
- [assurance-qsa-13b-system-utilities.yml](https://github.com/QRCS-CORP/QSC/blob/6004501a7c7e1f299b379d0718a663ae3ef0d2f6/.github/workflows/assurance-qsa-13b-system-utilities.yml)
- [assurance-qsa-13b-supplemental.yml](https://github.com/QRCS-CORP/QSC/blob/6004501a7c7e1f299b379d0718a663ae3ef0d2f6/.github/workflows/assurance-qsa-13b-supplemental.yml)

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
