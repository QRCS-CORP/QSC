# What the QSC analytical records establish

[QSC assurance](../README.md) · [Qualification decisions](StatusReconciliation.md) · [Analytical register](../../Assurance/Common/Reports/AnalyticalReview/analytical-evidence-register.json)

**QRCS traced all 233 selected analytical test identifiers to their original records.** The review separates 110 verified property results from timing measurements, measurement controls and compiled-code records. An engineer can use that distinction to determine exactly what a test established for a particular implementation.

An analytical record can show that a tool ran, that a property held within a bound or that the analysis stopped without a decision. This review separates those outcomes before drawing a conclusion about an implementation.

Use the result of the individual property check. A successful build or an uploaded analysis file alone cannot supply a missing verdict.

## How to read the 509 recorded observations

A test can record several observations. For example, one report can include both a control and the measurement made with that control. The rows below classify each recorded observation once.

| Observation | Rows | Engineering interpretation |
|---|---:|---|
| Statistical timing measurements | 162 | The method detected no difference between the specified input classes at the recorded sample size and threshold. |
| Reduced-sample timing measurements | 10 | The same outcome applies at the smaller recorded sample size. Keep these results separate when comparing measurement sensitivity. |
| Verified properties | 110 | Each property holds under the assumptions and bounds stated in its verification record. |
| Qualified controls | 126 | The measurement controls met their acceptance criteria. These observations assess the measurement method. |
| Technical observations reviewed within scope | 22 | The recorded conclusion applies to the specific operation or property examined. |
| Compiled-code records | 79 | These records locate or preserve the instructions to be examined. Of the 79, 42 retained disassemblies and six extractions awaited review, 29 recorded disassembly extraction and two mapped symbols to release binaries. |

For a compiled-code claim, follow the target from its symbol to the analysis result for the same build. For a timing claim, check the sample count, input classes, control and threshold. A timing result describes what the measurement could detect in that configuration. A proof of a property of the instructions requires its own supporting record.

## Review population

QSA-C06 used the [33-subject catalogue at c8c2a53](https://github.com/QRCS-CORP/QSC/tree/c8c2a539ab7fa7cbaffba02e73c92664a3dfab77/Assurance). QRCS verified file identities against the repository content identifiers and matched each selected test to the catalogue.

| Review step | Recorded result |
|---|---|
| Select analytical work | 98 of the 301 applicability entries covered timing, formal verification or compiled code. |
| Verify supporting documents | All 76 matched, comprising 25 results, 26 component applicability records, 24 analyses and the library applicability record. |
| Resolve the selected tests | All 233 distinct files matched their expected identities and all 233 test identifiers agreed with the index. |
| Reconcile execution counts | All 111 records declaring an execution count agreed with their recorded observations. |
| Count individual outcomes | 228 records supplied explicit observation lists, including nested lists. These yielded the 509 rows above. |

The review established traceability for the selected records. The original campaigns determine acceptance of each property. The [current catalogue](../../Assurance/index.json) covers a later publication snapshot.

[Original review](../../Assurance/Common/Reports/AnalyticalReview/README.md) · [Register and report checksums](../../Assurance/Common/Reports/AnalyticalReview/SHA256SUMS) · [Release assessment](ReleaseQualification.md)
