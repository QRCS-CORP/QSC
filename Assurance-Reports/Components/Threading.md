# Thread synchronization and event disposal

[QSC assurance](../README.md) · [Test index](../../Assurance/Components/Threading/Results/README.md) · [Results](../../Assurance/Components/Threading/Results/results.json) · [Assessment](#4-final-technical-security-assessment)

**The seven supplemental targets passed after QSC corrected the event disposal guard.** The eight initial targets also confirmed completion of parallel tasks and thread pool work.

Applications use events to wake waiting threads. The disposal checks asked what happens when a caller releases an event and how the implementation protects that transition.

[Qualification decision](../../Assurance/qualification-status.json#L735) · Results integrated, broader technical acceptance pending.

## 1. Qualification scope

The assessment covers asynchronous work, joined tasks, mutexes, thread pools and the lifecycle of event objects. The event correction has its own source revision and regression record.

| QSA-14A | Evaluated configuration |
|---|---|
| Revisions | Production [4889ff08](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736) · Corrected event source [95da7e6a](https://github.com/QRCS-CORP/QSC/commit/95da7e6a5e56605517c387ffa4cd82b941939cd4) · Workflow files [eeb97b0a](https://github.com/QRCS-CORP/QSC/commit/eeb97b0a0eca205c946b9e553ff3b14d1cfd12f8) |
| Platforms and builds | Baseline execution used Ubuntu 24.04 with GCC and Clang, Windows Server 2022 with MSVC and macOS 15 with Apple Clang. Linux supplied thread, address and undefined behaviour instrumentation. |

## 2. How the review evaluated the implementation

The review reproduced the original assertion in a debug build and exercised the corrected event lifecycle on revision 95da7e6. Separating the two versions keeps the coverage denominator tied to the code that ran.

## 3. Recorded results

| Check | Outcome |
|---|---|
| Task completion | [QSA-14A-parallel_completion](../../Assurance/Components/Threading/Results/Tests/QSA-14A-parallel_completion.json) and [QSA-14A-pool_completion](../../Assurance/Components/Threading/Results/Tests/QSA-14A-pool_completion.json) each passed in eight current observations. |
| Event correction | All seven supplemental targets passed on the corrected source. The retained debug, thread and memory instrumentation logs document that revision. |
| Race detection | ThreadSanitizer reported no race in the initial synchronized task workload. The initial workload did not exercise the event API. |
| Coverage | The corrected supplemental debug workload reached 99.04% of executable event lines. The original failed coverage attempt contributes no coverage credit. |

## 4. Final technical security assessment

The results support the repaired event disposal behaviour and completion of the tested worker tasks. The source distinction makes it possible to trace the corrected behaviour without losing the original assertion record.

Acceptance of the event fix applies to the corrected source. Cancellation, allocation failure, ownership under stress and bounded analysis of concurrent state transitions remain open across the asynchronous, event and thread pool interfaces.

## 5. Evidence and reproducibility

| Review question | Records |
|---|---|
| How were the results obtained? | [Detailed measurements](../../Assurance/Components/Threading/README.md) · [Technical analysis](../../Assurance/Components/Threading/Analysis/README.md) · [Coverage](../../Assurance/Components/Threading/Results/coverage.json) |
| Where are the original observations? | [Test index](../../Assurance/Components/Threading/Results/README.md) · [Results](../../Assurance/Components/Threading/Results/results.json) · [Artifact register](../../Assurance/Components/Threading/Results/artifacts.json) |
| Which conclusions apply? | [Claims](../../Assurance/Components/Threading/Results/claims.json) · [Method applicability](../../Assurance/Components/Threading/Results/applicability.json) · [Dependencies](../../Assurance/Components/Threading/Results/dependency-map.json) · [Integrity manifest](../../Assurance/SHA256SUMS) |

[How to interpret the methods](../Methods.md) · [Qualification decisions](../Reviews/StatusReconciliation.md) · [Release assessment](../Reviews/ReleaseQualification.md)
