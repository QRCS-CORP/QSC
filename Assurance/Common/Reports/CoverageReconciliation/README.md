# Production Code Coverage Reconciliation

A single coverage report can serve several components built into one executable. This review followed the file references back to their original measurements to establish which components shared a denominator.

The coverage review used 33 subjects. The later 34-subject register includes HQC native results without changing the earlier coverage denominator. See the [reader assessment](../../../../Assurance-Reports/Reviews/CoverageReconciliation.md) and [current qualification decisions](../../../../Assurance-Reports/Reviews/StatusReconciliation.md).

QRCS Corporation | Engineering Assurance

## Coverage evidence accounting

The QSC Assurance programme maintains source coverage measurements within the component qualification records. The consolidated review reconciled the complete set of distinct coverage records referenced by the master catalogue, preserving their source identities and the scope of each measurement.

| Accounting measure | Result |
|---|---:|
| Registered catalogue entries | 33 |
| Entries referencing coverage evidence | 32 |
| Distinct coverage records reconciled | 23/23 |
| Shared-reference groups reconciled | 5 |
| Prior coverage record identities matched | 6/6 |
| Structured summary accounting entries | 44 |

All registered coverage references were resolved. The six comparable foundational record identifiers match the preceding reconciliation.

## Measurement scope and interpretation

Coverage denominators are defined by the instrumented configuration and measurement method. The component records preserve measurements for executable lines, functions and branch outcomes as applicable. Shared evidence is accounted for once; compiler, platform, instruction-set and harness configurations retain their individual measurements. A library-wide union requires compatible line identities and a reconciled production denominator.

The reconciliation establishes catalogue-wide evidence accounting. It retains the original campaign measurement scope and acceptance dispositions.

## Evidence

- [Master assurance catalogue](../../../index.json)
- [Master assurance overview](../../../README.md)
- [Machine-readable coverage reconciliation](coverage-reconciliation.json)
- [Integrity manifest](SHA256SUMS)

The register records the catalogue snapshot and the source coverage record Git blob identifiers. The original component evidence remains the authoritative measurement record.
