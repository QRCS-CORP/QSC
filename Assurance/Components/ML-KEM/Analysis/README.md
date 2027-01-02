# ML-KEM (Kyber) key encapsulation technical assessment

Key encapsulation lets one party send a ciphertext from which the intended recipient recovers a shared secret. The checks compared the results of the two roles for the selected parameter sets. Use the result for the named parameter set and measured source. A protocol that authenticates the peers has separate requirements.

[Read the ML-KEM assessment](../../../../Assurance-Reports/Components/ML-KEM.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L816)

The source-pinned execution evidence supports scoped implementation qualification.

## Recorded findings

- The ARM64 Montgomery low-word multiplication uses unsigned modular arithmetic; the corresponding sanitizer profiles passed.
- The message-to-polynomial selection uses a compiler value barrier. The selected scalar timing profiles and two relational targets completed with qualified controls.
- Kyber-1280 is a QSC-specific extension. The independent parameterized oracle was calibrated against 180 standardized public cases and matched 16 extension cases on each of scalar, AVX2 and ARM64.

## Remaining acceptance obligations

- Complete semantic reconciliation of release binaries, including interprocedural dispatch and all relevant targets.
- Inherited dependency property acceptance and configuration equivalence.
- Remaining targeted API, lifecycle and leakage obligations beyond the executed scope.

[Result register](../Results/results.json) · [Applicability](../Results/applicability.json) · [Dependencies](../Results/dependency-map.json)
