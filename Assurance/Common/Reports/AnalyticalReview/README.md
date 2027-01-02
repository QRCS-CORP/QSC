# Analytical evidence reconciliation

An analytical record can show that a tool ran, that a property held within a bound or that the analysis stopped without a decision. This review separates those outcomes before drawing a conclusion about an implementation.

Use the result of the individual property check. A successful build or an uploaded analysis file alone cannot supply a missing verdict. See the [reader assessment](../../../../Assurance-Reports/Reviews/AnalyticalReview.md) and [current qualification decisions](../../../../Assurance-Reports/Reviews/StatusReconciliation.md).

QRCS Corporation | Engineering Assurance

## Evidence review basis

The QSC Assurance programme records complementary analytical evidence from bounded verification, statistical timing measurements, compiled-code extraction and scoped analytical review. This reconciliation establishes a consistent inventory of those records at [the reviewed repository revision](https://github.com/QRCS-CORP/QSC/commit/c8c2a539ab7fa7cbaffba02e73c92664a3dfab77).

The review resolved the registered result, applicability and analytical report references, selected the applicable analytical test-record references, and reconciled the individual test records against their declared identities. Each retrieved record was independently verified using its Git blob representation.

| Review measure | Result |
|---|---:|
| Component catalogue entries | 33 |
| Distinct result, applicability and analytical report files verified | 76/76 |
| Selected analytical applicability entries | 98 |
| Distinct referenced test records resolved and identity-verified | 233/233 |
| Indexed test record identities matched | 233/233 |
| Records containing explicit observation arrays | 228 |
| Declared execution counts reconciled | 111/111 |
| Structured observation rows | 509 |

## Analytical results accounting

The reviewed records use discipline-specific status labels. The review reconciled those labels across direct and nested observation schemas, retaining the distinctions between recorded verification outcomes, timing observations, qualified measurement controls and compiled-code evidence.

| Recorded observation class | Count |
|---|---:|
| Timing measurements recording no detected difference | 162 |
| Reduced-sample timing measurements recording no detected difference | 10 |
| Verified analytical outcomes | 110 |
| Qualified measurement controls | 126 |
| Scoped reviewed observations | 22 |
| Compiled-code extraction, retention and symbol-mapping evidence | 79 |
| Total structured observation rows | 509 |

The machine-readable register preserves the exact recorded status labels and the reviewed test-record identifiers. The compiled-code accounting includes disassembly retention, extraction and release-symbol mapping. These are evidence-generation and review artifacts, distinct from a completed verification outcome. Qualified controls establish the measurement-control results for their respective campaigns; the timing observations retain their recorded sample sizes and configurations.

## Analytical assessment

The reviewed results demonstrate an extensive body of recorded analytical work with consistently resolved test-record references and reconciled execution counts. Verification outcomes remain associated with their original properties, assumptions, configurations and bounds. Statistical measurements retain their original methodology and sample scope.

This reconciliation establishes the analytical evidence inventory and its recorded observation accounting. It preserves each originating campaign's acceptance disposition. New proof execution, native timing execution, compiled-code analysis and independent re-verification of primary archives remain separate activities from the documentary reconciliation.

## Evidence and traceability

- [Machine-readable analytical evidence register](analytical-evidence-register.json)
- [Report integrity manifest](SHA256SUMS)
- [Master Assurance catalogue](../../../index.json)
- [Master Assurance overview](../../../README.md)
