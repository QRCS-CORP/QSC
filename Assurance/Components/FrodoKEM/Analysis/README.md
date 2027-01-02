# FrodoKEM technical assessment

FrodoKEM establishes a shared secret through key encapsulation. The native checks compared digests of the key pair, ciphertext and shared secret with the corresponding reference record. Native functional qualification is complete. Extended technical acceptance remains open.

[Read the FrodoKEM assessment](../../../../Assurance-Reports/Components/FrodoKEM.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L871)

Native functional conformance is supported by zero failing groups across 18 accepted profiles, including eight sanitizer profiles. All three SHAKE parameter sets matched retained reference-derived digests. This establishes correspondence for the exercised records, not independent implementation reproduction or a general leakage claim. Two superseded CPU-feature preflight records are retained separately; no production source changes were required.

## Remaining acceptance obligations

- Reproduce the original public KAT corpus with an independent implementation.
- Execute and retain static analysis and source coverage observations.
- Extend API, lifecycle and concurrency qualification beyond the exercised callbacks.
- Execute targeted robustness and platform-native fault qualification.
- Complete timing, bounded and relational machine-code verification and semantic review.
- Accept inherited dependency properties for matching configuration and revision.

[Results](../Results/results.json) · [Applicability](../Results/applicability.json) · [Dependencies](../Results/dependency-map.json)
