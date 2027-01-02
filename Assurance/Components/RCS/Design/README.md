# RCS design assurance obligations

RCS protects a stream of records. The sending and receiving applications must agree on where each call ends and when to check the authentication tag. The [Lean 4 report](../../../../Assurance-Reports/Lean4/RCS.md) identifies the separate mathematical statements and their assumptions.

[Read the RCS assessment](../../../../Assurance-Reports/Components/RCS.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L290)

Source baseline: `6b9f223b84b0614557d4051892786a0fcdbaa914`.

This register separates completed computations from proposed security arguments. The round algebra and arithmetic model scripts address P01, P03, portions of P06 and P12. Tool acceptance establishes the stated properties only. The C-model and binary runs address selected implementation contracts and do not establish mathematical construction security.

| Obligation | Method and acceptance gate |
|---|---|
| P01, P03 | Exact round algebra and MDS minors; reconcile reference round layout with implementation. |
| P02 | Differential checks across compiled backends; distinguish empirical comparisons from universal equivalence. |
| P06, P07 | Output slice and encoding review; conditional joint pseudorandomness assumption for the keyed cSHAKE profile. Distinct slices alone do not prove independent keys. |
| P08 | Conditional CTR argument using a pseudorandom wide-block permutation and disjoint consumed counter ranges. Establish the PRP switching term for the total number of blocks before assigning a concrete bound. |
| P09, P10, P11 | Define authenticated transcript grammar and stateful KMAC semantics, then reconcile injectivity, freshness, acceptance and chaining with the specification. One-shot MAC results do not automatically prove stateful composition. |
| P12 | Integer counter and payload accounting model; compare with the exact C guard and platform word widths. |
| P13 | Finalized decryption and quarantine semantics; non-finalized plaintext is not authenticated until successful finalization. |
| P04, P05 | Reconcile published differential and linear arguments separately for each round count; no new bound is asserted by MDS verification alone. |
| P14–P16 | Derive classical, quantum and multi-user bounds under explicit assumptions and usage limits. Do not transfer extended-round claims to defaults without proof. |

The full security reduction and latest specification/analysis reconciliation remain open; this register is not a completed proof. No secret production data is used.
