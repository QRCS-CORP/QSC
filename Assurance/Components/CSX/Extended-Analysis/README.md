# CSX extended analytical review | QSA-05A

The 20-round and 40-round profiles have separate operating requirements. The design report and executable results answer different questions. The [implementation results](../../../../Assurance-Reports/Components/CSX.md#3-recorded-results) identify the tested builds. The analysis below retains its original assumptions and limits.

[Read the CSX assessment](../../../../Assurance-Reports/Components/CSX.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L321)

[CSX component report](../README.md) · [Primary evidence](../Results/README.md)

## Quantitative and mathematical evidence

| Measurement | 20 rounds | 40 rounds |
|---|---:|---:|
| Inverse trials | 256 | 256 |
| Feed-forward diffusion observations | 16,384 | 16,384 |
| Minimum output bits changed | 442 | 450 |
| Maximum output bits changed | 579 | 575 |
| Mean output bits changed | 512.108765 | 511.809448 |

Three exact integer-model obligations returned UNSAT for their negations, establishing the modeled counter, byte-count and key-slice properties. The empirical diffusion table quantifies output-bit changes; characteristic and hull analysis concerns a distinct cryptanalytic property of the keyed construction. [Design reconciliation](../Design/RECONCILIATION.md) · [Model](../Design/Proofs/model.py).

## Construction-security review

The source-aligned conditional argument models a keyed counter-to-keystream PRF, disjoint counter allocation and agreed framing, with a separate real online authentication assumption. The privacy and integrity hybrids are stated in the [conditional construction-security statement](../Design/RECONCILIATION.md#conditional-construction-security-statement). The real primitive advantage estimates and general chained-state grammar remain formal obligations.

## Compiled evidence

| Result | Recorded scope |
|---|---:|
| Original release identities reconciled | 22 |
| ELF instruction-byte rows verified | 79,816 |
| ELF instruction bytes verified | 334,990 |
| Comparison and erasure leaf bodies examined | 44 |
| Recognized leaf instruction-byte rows verified | 1,276 |
| Leaf instruction bytes verified | 4,934 |
| Distinct comparison variants reviewed | 8 |
| Distinct erasure variants reviewed | 5 |
| Selected scalar BINSEC targets verified | 2 |

[Release inventory](../Analysis/release-inventory.json) · [Semantic review](../Analysis/SEMANTIC-REVIEW.md) · [Leaf variants](../Analysis/leaf-review.json) · [Per-profile test record](../Results/Tests/QSA-CSX-BINARY-001.json).

The compiled evidence establishes the documented comparison and erasure behavior at the inspected entry points. The construction-security model and its quantitative advantage assumptions are stated above, and the semantic review identifies the interprocedural analysis scope.
