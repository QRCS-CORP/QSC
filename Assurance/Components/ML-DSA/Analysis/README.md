# ML-DSA (Dilithium) digital signatures technical assessment

The source-pinned execution evidence supports scoped implementation qualification.

## Recorded findings

- The ARM64 Montgomery low-word multiplication uses unsigned modular arithmetic. The repaired GCC and Apple Clang sanitizer profiles each completed 48 named groups with zero failures.
- Independent dilithium-py correspondence covered 210 distinct public fixtures including deterministic and hedged signing; the same fixture corpus was exercised on scalar and AVX2.
- Polynomial codec timing screens, bounded checks and selected scalar binary verification establish scoped properties; complete signing leakage analysis remains a separate obligation.

## Remaining acceptance obligations

- Complete semantic reconciliation of release binaries, including interprocedural dispatch and all relevant targets.
- Inherited dependency property acceptance and configuration equivalence.
- Remaining targeted API, lifecycle and leakage obligations beyond the executed scope.

[Result register](../Results/results.json) · [Applicability](../Results/applicability.json) · [Dependencies](../Results/dependency-map.json)
