# Production code coverage

[QSC assurance](../README.md) · [Coverage register](../../Assurance/Common/Reports/CoverageReconciliation/coverage-reconciliation.json) · [Source inventory](ImplementationReview.md)

**QRCS traced all 23 distinct coverage records referenced by the reviewed catalogue.** Those records served 32 of the 33 subjects in that snapshot. Five groups of subjects shared evidence. Counting each record once lets reviewers trace a measurement to the build that produced it.

A single coverage report can serve several components built into one executable. This review followed the file references back to their original measurements to establish which components shared a denominator.

The coverage review used 33 subjects. The later 34-subject register includes HQC native results without changing the earlier coverage denominator.

## What the figures measure

| Unit | Result | Meaning |
|---|---:|---|
| Catalogue subjects | 33 | The population in the [QSA-C03 catalogue at bbcca1c](https://github.com/QRCS-CORP/QSC/tree/bbcca1c2568d166e21cb9c7408a47d93ea81aea7/Assurance). |
| Subjects with a coverage reference | 32 | Each points directly or through its family to recorded measurements. |
| Distinct records | 23 of 23 | Every registered coverage file was located and reconciled. |
| Earlier records compared | 6 of 6 | The file identities matched the preceding review. |
| Summary entries | 44 | A single file can record several configurations or measurement units. |

The fraction 23 of 23 measures how completely the review accounted for the files. Each file has its own denominator for the proportion of code exercised. For example, line coverage counts executed lines among the executable lines in that build. Branch coverage asks which outcomes the observed runs exercised. A line can execute while one of its branch outcomes remains unobserved.

## How to compare configurations

1. Identify the source revision, compiler, platform, enabled instructions and test harness. Select the record for the build in question.
2. Compare like measures. The [AES coverage record](../../Assurance/Components/AES/Results/coverage.json) and the [TLS 1.3 coverage record](../../Assurance/Components/TLS13/Results/coverage.json) each define their own instrumented population.
3. For a shared result, follow the common file. The [SHA-2 family](../Components/SHA2.md) reports measurements through [one family record](../../Assurance/Components/SHA2/Results/coverage.json).
4. Interpret unexecuted code against the configuration. A disabled backend and an enabled error path that the harness never reached call for different explanations.

A library-wide percentage would require a common production source inventory, stable line identities across builds and a single count for each line reached by multiple configurations. The register preserves the separate measurements and leaves that combined percentage open.

[Original review](../../Assurance/Common/Reports/CoverageReconciliation/README.md) · [Register and report checksums](../../Assurance/Common/Reports/CoverageReconciliation/SHA256SUMS) · [Catalogue status](StatusReconciliation.md)
