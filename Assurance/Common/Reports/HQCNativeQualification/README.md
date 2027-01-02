# HQC native qualification evidence reconciliation

HQC establishes a shared secret between the holder of a public key and the recipient of a ciphertext. Each test group recorded a separate observation for each build.

All 18 jobs passed. Eight groups across 54 builds produced 432 passing observations. The native functional campaign is complete. Extended acceptance remains open. Its eight records are pinned to the original evidence revision.

[Methods, results and conclusion](../../../../Assurance-Reports/Reviews/HQCNativeQualification.md) · [Qualification decision](../../../qualification-status.json#L899)

QRCS Corporation | Engineering Assurance

## Qualification basis

HQC (Hamming Quasi-Cyclic) is a code-based key encapsulation mechanism selected by NIST for standardization. QSC maintains a registered native functional qualification campaign for its implemented HQC version. The evaluation establishes the functional and instrumented execution results for the recorded implementation and build profiles.

## Recorded qualification

| Measure | Result |
|---|---:|
| Successful GitHub Actions jobs | 18/18 |
| Successful builds | 54 |
| Release profiles | 10 |
| Sanitizer profiles | 8 |
| Native functional group executions | 432 |
| Sanitizer group executions | 192 |
| Generic KEM round-trip observations | 5,400 |
| Sanitizer KEM round-trip observations | 2,400 |

Group executions and KEM round-trip observations are distinct accounting units. The sanitizer observations are reported separately within the original campaign accounting and are not added to the native totals.

## Evidence provenance and source reconciliation

The recorded historical source revision is [edaab8bed402a08d1c2716492545553abf59afb0](https://github.com/QRCS-CORP/QSC/commit/edaab8bed402a08d1c2716492545553abf59afb0). The reconciliation confirmed 18 successful jobs directly from the GitHub Actions run, and 55 matching retained component-manifest entries. All six registered HQC implementation translation units match their historical Git blob identities at [the reviewed repository revision](https://github.com/QRCS-CORP/QSC/commit/230eabedeb5db7bfb3641cdb2b9659eeffeb23f2).

The source identity comparison is specific to those translation units. The execution evidence retains the source, dependency and configuration scope documented in the historical campaign.

## Primary evidence integrity and acceptance

The primary evidence was independently reconciled against its archive register and embedded integrity manifests. Verification covered the complete retained native qualification record.

| Evidence verification measure | Result |
|---|---:|
| Original archive SHA-256 matches | 18/18 |
| Original archive size and CRC checks | 18/18 |
| Registered archive member SHA-256 matches | 462/462 |
| Embedded manifest entries verified | 444/444 |
| Indexed test records reconciled | 8/8 |
| Indexed passing observations traced to retained artifacts | 432/432 |

All indexed observations record a passing result and match their registered execution run and archive-member reference. The record-level source revision agrees with the historical campaign source identity for all eight registered test records.

## Technical assessment

The recorded functional and sanitizer-instrumented executions establish the observed native implementation behavior across the 18 successful qualification configurations. The verified primary archives, execution observations and source identifiers establish an internally consistent native functional qualification record. The native evidence reconciliation is complete. Broader component qualification retains its separately defined analytical scope.

## Supporting evidence

- [GitHub Actions native qualification](https://github.com/QRCS-CORP/QSC/actions/runs/49961472169)
- [Historical results record](https://github.com/QRCS-CORP/QSC/blob/cc9098c405bce8a699d3e0ad8a911882e0971c5f/Assurance/Components/HQC/Results/results.json)
- [Test index](https://github.com/QRCS-CORP/QSC/blob/cc9098c405bce8a699d3e0ad8a911882e0971c5f/Assurance/Components/HQC/Results/README.md)
- [Claim register](https://github.com/QRCS-CORP/QSC/blob/cc9098c405bce8a699d3e0ad8a911882e0971c5f/Assurance/Components/HQC/Results/claims.json)
- [Archive register](https://github.com/QRCS-CORP/QSC/blob/cc9098c405bce8a699d3e0ad8a911882e0971c5f/Assurance/Components/HQC/Results/artifacts.json)
- [Applicability register](https://github.com/QRCS-CORP/QSC/blob/cc9098c405bce8a699d3e0ad8a911882e0971c5f/Assurance/Components/HQC/Results/applicability.json)
- [Dependency register](https://github.com/QRCS-CORP/QSC/blob/cc9098c405bce8a699d3e0ad8a911882e0971c5f/Assurance/Components/HQC/Results/dependency-map.json)
- [Machine-readable reconciliation](results.json)
- [Integrity manifest](SHA256SUMS)
- [NIST post-quantum standardization programme](https://csrc.nist.gov/Projects/post-quantum-cryptography/post-quantum-cryptography-standardization)

[Return to the master Assurance overview](../../../README.md).
