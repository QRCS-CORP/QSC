# HQC native qualification evidence reconciliation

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

## Technical assessment

The recorded functional and sanitizer-instrumented executions establish the observed native implementation behavior across the 18 successful qualification configurations. This reconciliation accepts the historical execution record and its documented scope as the basis for the remaining component qualification process. It does not alter the implementation or commission new executions.

## Supporting evidence

- [GitHub Actions native qualification](https://github.com/QRCS-CORP/QSC/actions/runs/49961472169)
- [Historical results record](https://github.com/QRCS-CORP/QSC/blob/assurance/qsa-17b-evidence-records/Assurance/Components/HQC/Results/results.json)
- [Machine-readable reconciliation](results.json)
- [Integrity manifest](SHA256SUMS)
- [NIST post-quantum standardization programme](https://csrc.nist.gov/Projects/post-quantum-cryptography/post-quantum-cryptography-standardization)

[Return to the master Assurance overview](../../../README.md).
