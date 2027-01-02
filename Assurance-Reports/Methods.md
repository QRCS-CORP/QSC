# Reading a QSC assurance result

[Component reports](README.md#component-reports) · [Design proofs](Lean4/README.md) · [Qualification decisions](Reviews/StatusReconciliation.md)

**Start with the property and the build that matter to your application.** For example, agreement with a published authentication tag, absence of an out-of-bounds write in a particular model and a limit on forgery probability are three separate claims. Each has its own evidence.

## Follow one result

| Step | Example using QMAC |
|---|---|
| Identify the question | The [QMAC implementation report](Components/QMAC.md) presents reference comparisons and bounded checks. A reviewer interested in the C verification can follow the bounded checks directly. |
| Look up the identifier | The [QMAC test index](../Assurance/Components/QMAC/Results/README.md) lists QSA-QMAC-BMC-001 once. The [individual record](../Assurance/Components/QMAC/Results/Tests/QSA-QMAC-BMC-001.json) identifies the observation. |
| Read the unit | The [detailed measurements](../Assurance/Components/QMAC/README.md) report 5,933 successful property checks for that target. This is one target with many checks. The [second target](../Assurance/Components/QMAC/Results/Tests/QSA-QMAC-BMC-002.json) has 6,156 checks of its own. |
| Match the build | Compare the production revision, harness, compiler, options and model bounds with the configuration you intend to use. The [artifact register](../Assurance/Components/QMAC/Results/artifacts.json) locates the original material. |
| Check the security premise | For the effect of a change in message partitioning, see [QMAC-03](Lean4/QMAC.md). For the forgery claim, read the assumptions on key derivation, tag length and nonce use alongside the bound. |

## What each method establishes

| Method | Evidence it supplies | Limit to check |
|---|---|---|
| Known answers and independent references | The implementation produced the expected bytes or decision for the specified inputs. | A shared fixture counts once as an input even when several builds execute it. |
| Native and interoperability runs | The selected builds completed operations, including exchanges with the named peer when applicable. | Operating system, architecture, backend, peer version and negotiated profile |
| Sanitizers, concurrency checks and fuzzing | Instrumentation examined the paths reached under the recorded workload. | The inputs, memory checks, thread schedules and stopping criteria |
| Coverage | A particular build reached a measured share of compiled functions, lines or branches. | A line can execute even when one branch remains unvisited. Build options can change the denominator. |
| Statistical timing | The reported statistic compares the chosen classes of inputs with a specified decision threshold. | A result below threshold means the experiment detected no difference at that sensitivity. It cannot establish constant time for every input and machine. |
| CBMC and solver checks | A bounded C model checker or a mathematical solver checked a specified property under explicit assumptions. | Inspect the actual function or abstraction, allowed lengths, loop limits and solver result. |
| BINSEC and compiled-code review | Relational verification compares selected binary executions. Manual review can examine instructions, branches or erasure. | Establish which binary, entry point and paths the result covers. Extracting instructions alone leaves their behavior to be assessed. |
| Lean 4 | The checker established a mathematical statement for every input admitted by its hypotheses. | Read the formal statement, its premises and its correspondence to the implementation. |

## Counts and decisions

A **profile** identifies a configuration. A **job** runs one or more activities. A **group** can contain several cases and run on multiple profiles. A **test identifier** names a registered check. An **observation** records an outcome or measurement. A control checks whether the method can detect a known condition. A deliberate rejection can therefore be the expected outcome of a control.

A [claim](../Assurance/claims.json) describes the conclusion under review. The [method register](../Assurance/applicability.json) records which checks apply. The [dependency map](../Assurance/dependency-map.json) identifies the other components whose properties must hold. Before relying on a result for a different build, compare its source, options, dependencies and calling contract with the reviewed configuration.

The [original manifest](../Assurance/SHA256SUMS) identifies the preserved evidence files. The [proof directory](Lean4/Evidence.md) separately identifies the registered Lean models and their reviewed runs. The [release review](Reviews/ReleaseQualification.md) explains how these engineering findings relate to a release decision.

## Using the dated reports

| Record | What QRCS did | What the reader may count |
|---|---|---|
| [Native platform review](../docs/pdf/qsc_technical_qualification_report_2026-11-06.pdf) | Compiled and exercised the selected offline configurations and checked the two consolidated evidence gates. | All 15 configurations and both gates passed. The configurations describe that source archive. |
| [ACVTS Demo](../docs/pdf/qsc_acvts_qualification_report.pdf) | Submitted responses for the selected algorithm vector sets to the NIST demonstration service and recorded the server decisions. | All 25 targets passed across 86 vector sets. The demonstration results confer no production algorithm certificate or module validation. |
| [Registered component work](Reviews/StatusReconciliation.md) | Traced test identifiers to builds, input classes and outcomes. | 1,239 records reside in the current catalogue and eight [HQC records](Reviews/HQCNativeQualification.md) are pinned to their original revision. Together they account for 1,247 identifiers. |
| [Mathematical verification](Lean4/Evidence.md) | Matched each declaration to its checked statement, class and review. | The 144 statements count separately from native cases and profile executions. |

A recorded rejection can be the intended result. An unavailable device, a skipped check or a cancelled job provides no successful observation by itself. Where a workflow ended early, the report identifies any individual result retained before it stopped and the separate evidence used to resolve the remainder.
