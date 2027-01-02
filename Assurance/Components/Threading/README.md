# Asynchronous execution and threading assurance and verification evidence

Applications use events to wake waiting threads. The disposal checks asked what happens when a caller releases an event and how the implementation protects that transition.

The eight initial targets covered task and thread-pool completion. All seven supplemental targets passed after correction of the event disposal guard. The event result belongs to the corrected source revision. The earlier task results retain their original source identity.

[Methods, results and conclusion](../../../Assurance-Reports/Components/Threading.md) · [Qualification decision](../../qualification-status.json#L735)

**Campaign:** QSA-14A | **Disposition:** registered implementation qualification evidence consolidated.

[QSC assurance overview](../../README.md) | [Results](Results/results.json) | [Test index](Results/README.md) | [Primary archives](Results/artifacts.json) | [Technical assessment](Analysis/README.md)

## Qualification summary

Asynchronous execution and threading: 8/8 initial and 7/7 supplemental targets passed; scoped evidence retained. Evaluated scope: async, event, threadpool, mutex and joined task contracts.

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

## 1. Technology and implementation

Asynchronous execution and threading provide event, mutex, thread-pool and task lifecycle services; state and ownership contracts are important in concurrent applications.

Remediated event source: [95da7e6a5e56605517c387ffa4cd82b941939cd4](https://github.com/QRCS-CORP/QSC/commit/95da7e6a5e56605517c387ffa4cd82b941939cd4). Seven regression targets passed on the repaired blob.
async, event, threadpool, mutex and joined task contracts.

Original source: [4889ff080750cbbe490b18253040201a38863736](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Executed revisions and exact artifact profiles are retained in the result register.

## 2. Test methodology and acceptance criteria

Native task and synchronization regression, supplemental event lifecycle qualification on repaired source, Debug, TSan and ASan/UBSan execution, and source-bound coverage.

Individual records identify completed observations, expected controls and the applicable analytical methods.

## 3. Execution environment

Recorded successful job labels include `ubuntu-24.04 / clang / BASELINE / native`, `ubuntu-24.04 / gcc / BASELINE / coverage`, `windows-2022 / msvc / BASELINE / native`, `ubuntu-24.04 / gcc / BASELINE / static`, `ubuntu-24.04 / gcc / BASELINE / native`, `ubuntu-24.04 / gcc / BASELINE / tsan`, `ubuntu-24.04 / gcc / BASELINE / asan-ubsan`, `macos-15 / clang / BASELINE / native`. The [execution register](Results/README.md) locates precise settings and revisions.

## 4. Results by discipline

| Test ID | Current outcomes | All indexed observations |
|---|---|---|
| [QSA-14A-F01](Results/Tests/QSA-14A-F01.json) | PASS: 8 | 9 |
| [QSA-14A-F02](Results/Tests/QSA-14A-F02.json) | PASS: 8 | 9 |
| [QSA-14A-PARALLEL](Results/Tests/QSA-14A-PARALLEL.json) | PASS: 8 | 9 |
| [QSA-14A-S01](Results/Tests/QSA-14A-S01.json) | PASS: 7 | 13 |
| [QSA-14A-S02](Results/Tests/QSA-14A-S02.json) | PASS: 7 | 13 |
| [QSA-14A-S03](Results/Tests/QSA-14A-S03.json) | PASS: 7 | 13 |
| [QSA-14A-WORKER](Results/Tests/QSA-14A-WORKER.json) | PASS: 8 | 9 |
| [QSA-14A-core](Results/Tests/QSA-14A-core.json) | Passed: 8 | 9 |
| [QSA-14A-extended](Results/Tests/QSA-14A-extended.json) | Passed: 8 | 9 |
| [QSA-14A-initial](Results/Tests/QSA-14A-initial.json) | Passed: 8 | 9 |
| [QSA-14A-parallel_completion](Results/Tests/QSA-14A-parallel_completion.json) | PASS: 8 | 9 |
| [QSA-14A-pool_completion](Results/Tests/QSA-14A-pool_completion.json) | PASS: 8 | 9 |
| [QSA-14A-supplemental](Results/Tests/QSA-14A-supplemental.json) | Passed: 7 | 13 |
| [QSA-14A-ubuntu-24.04-gcc-BASELINE-coverage](Results/Archives/github-actions-artifact-16828209127.zip) | 49433125284 | current |
| [QSA-14A-ubuntu-24.04-gcc-BASELINE-asan-ubsan](Results/Archives/github-actions-artifact-16829209717.zip) | 49433125284 | current |
| [QSA-14A-windows-2022-msvc-BASELINE-native](Results/Archives/github-actions-artifact-16829359399.zip) | 49433125284 | superseded |
| [QSA-14A-ubuntu-24.04-gcc-BASELINE-tsan](Results/Archives/github-actions-artifact-16829852224.zip) | 49433125284 | current |
| [QSA-14A-ubuntu-24.04-gcc-BASELINE-native](Results/Archives/github-actions-artifact-16829862372.zip) | 49433125284 | current |
| [QSA-14A-ubuntu-24.04-clang-BASELINE-native](Results/Archives/github-actions-artifact-16830233117.zip) | 49433125284 | current |
| [QSA-14A-ubuntu-24.04-gcc-BASELINE-static](Results/Archives/github-actions-artifact-16830590018.zip) | 49433125284 | current |
| [QSA-14A-windows-2022-msvc-BASELINE-native](Results/Archives/github-actions-artifact-16831458192.zip) | 49438277811 | current |
| [QSA-14A-macos-15-clang-BASELINE-native](Results/Archives/github-actions-artifact-16833154575.zip) | 49438277811 | current |
| [QSA-14A-supplemental-ubuntu-24.04-clang-BASELINE-native](Results/Archives/github-actions-artifact-16838484786.zip) | 49455898727 | superseded |
| [QSA-14A-supplemental-ubuntu-24.04-gcc-BASELINE-coverage](Results/Archives/github-actions-artifact-16838504931.zip) | 49455898727 | superseded |
| [QSA-14A-supplemental-ubuntu-24.04-gcc-BASELINE-native](Results/Archives/github-actions-artifact-16839503916.zip) | 49455898727 | superseded |
| [QSA-14A-supplemental-ubuntu-24.04-gcc-BASELINE-tsan](Results/Archives/github-actions-artifact-16839814619.zip) | 49455898727 | superseded |
| [QSA-14A-supplemental-ubuntu-24.04-gcc-BASELINE-asan-ubsan](Results/Archives/github-actions-artifact-16839849619.zip) | 49455898727 | superseded |
| [QSA-14A-supplemental-windows-2022-msvc-BASELINE-native](Results/Archives/github-actions-artifact-16839894588.zip) | 49455898727 | superseded |
| [QSA-14A-supplemental-macos-15-clang-BASELINE-native](Results/Archives/github-actions-artifact-16840162932.zip) | 49455898727 | superseded |
| [QSA-14A-remediation-ubuntu-24.04-gcc-BASELINE-asan-ubsan](Results/Archives/github-actions-artifact-16843458762.zip) | 49465618656 | current |
| [QSA-14A-remediation-ubuntu-24.04-gcc-BASELINE-native](Results/Archives/github-actions-artifact-16844123021.zip) | 49465618656 | current |
| [QSA-14A-remediation-ubuntu-24.04-gcc-BASELINE-tsan](Results/Archives/github-actions-artifact-16844307692.zip) | 49465618656 | current |
| [QSA-14A-remediation-ubuntu-24.04-clang-BASELINE-native](Results/Archives/github-actions-artifact-16844902023.zip) | 49465618656 | current |
| [QSA-14A-remediation-ubuntu-24.04-gcc-BASELINE-coverage](Results/Archives/github-actions-artifact-16845000891.zip) | 49465618656 | current |
| [QSA-14A-remediation-windows-2022-msvc-BASELINE-native](Results/Archives/github-actions-artifact-16845010925.zip) | 49465618656 | current |
| [QSA-14A-remediation-macos-15-clang-BASELINE-native](Results/Archives/github-actions-artifact-16845380376.zip) | 49465618656 | current |

### Source coverage

Initial configuration: Linux GCC 13.3.0, Debug, BASELINE.

| Module | Executable lines | Lines executed | Branches reached | Branch outcomes taken |
| --- | --- | --- | --- | --- |
| async.c | 271 | 24.72% | 29.03% | 17.2% |
| event.c | 103 | 0% | 0% | 0% |
| threadpool.c | 258 | 39.15% | 41.03% | 27.56% |

Supplemental harnesses retain separate coverage denominators:

| Profile | Module | Lines executed |
| --- | --- | --- |
| Remediated GCC Debug BASELINE supplemental | event | 99.04% |
| Remediated GCC Debug BASELINE supplemental | async | 22.14% |
| Remediated GCC Debug BASELINE supplemental | threadpool | 0% |

The [coverage register](Results/coverage.json) preserves the original artifact references and measured scope. Separate harness percentages are not aggregated.

## 5. Technical assessment

- All seven remediated supplemental jobs passed; original Debug assertion reproduced and retained as historical evidence. Debug event tests, TSan and ASan/UBSan logs verified.
- Original failed coverage run is not counted as valid coverage; corrected event.c has a different executable-line denominator.
- Existing offline CAVP workflow automatically triggered by the source edit (run 49465618634); not counted in the supplemental matrix.

### Remaining acceptance scope

- Retain separate original and remediated source identities; integrate only qualified event.c repair during acceptance.
- Residual event/async/threadpool applicability, cancellation, allocation-failure and bounded ownership/state analysis remain open.

## 6. Evidence and reproduction

See [coverage](Results/coverage.json), [applicability](Results/applicability.json), [dependencies](Results/dependency-map.json), [claims](Results/claims.json), and [SHA-256 manifest](SHA256SUMS).
Original and superseded attempts are retained separately. No physical-device or blanket API, timing, or transitive security claim is inferred.

Executed workflow definitions:
- [assurance-qsa-14a-threading.yml](https://github.com/QRCS-CORP/QSC/blob/eeb97b0a0eca205c946b9e553ff3b14d1cfd12f8/.github/workflows/assurance-qsa-14a-threading.yml)
- [assurance-qsa-14a-supplemental.yml](https://github.com/QRCS-CORP/QSC/blob/eeb97b0a0eca205c946b9e553ff3b14d1cfd12f8/.github/workflows/assurance-qsa-14a-supplemental.yml)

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
