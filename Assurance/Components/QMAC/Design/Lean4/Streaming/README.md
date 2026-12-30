# QMAC-03 · Streaming equivalence and polynomial recurrence

**Checked exact · 2026-12-30 · QRCS-LEAN-1.0**

For any fixed 32-byte subkeys H and F, all partitions of an admitted message produce the same accumulator, pending bytes, count and final tag. The tag encodes **Pₘ(H) + F**, where Pₘ is the [QMAC-02 polynomial](../Framing/README.md) and addition is XOR in the [QMAC-01 field](../Field/README.md).

[Theorem](StreamingModel.lean) · [Registered type](Verify.lean) · [Measured revision](https://github.com/QRCS-CORP/QSC/commit/b74d24b66298f7e3d7d1dafa78c224949370e265) · [Run 52854685412](https://github.com/QRCS-CORP/QSC/actions/runs/52854685412) · [Job 163620804141](https://github.com/QRCS-CORP/QSC/actions/runs/52854685412/job/163620804141) · [Evidence review](Results/evidence-review.json) · [Retained ZIP](Results/QSA-LEAN-01_QMAC-03_18282159570.zip)

## Exact result

For a prefix of n bytes the accumulator covers the first floor(n / 32) complete blocks. Concatenating those blocks with the pending suffix reproduces the prefix exactly. The suffix has n mod 32 bytes. The counter retains n before padding. When the total is below 2⁶⁴, every prefix count fits in 64 bits.

| Operation | Checked identity | Lean source |
|---|---|---|
| Split | Processing a complete prefix and retaining its short suffix loses no bytes and preserves order. | [StreamSplit](StreamSplit.lean) |
| Update | Appending two chunks before an update gives the same state as updating with each in turn, for every starting state. | [StreamState](StreamState.lean) |
| Absorb | From Y₀ = 0, each encoded block Bᵢ gives Yᵢ = (Yᵢ₋₁ + Bᵢ)H. From any starting Y, folding k blocks yields YHᵏ plus the evaluation of their polynomial. | [StreamHorner](StreamHorner.lean) |
| Finalize | Complete the suffix with 0x80 and zero fill, then absorb the count block. These blocks and the absorbed prefix equal the independent full-message frame. XOR F exactly once. | [StreamFinal](StreamFinal.lean) |

The final tag equality holds both as a 32-byte value against the complete-frame fold and as a field element against polynomial evaluation. No randomness premise enters this proof.

## API domain and source mapping

The model starts after [successful initialization](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c#L325-L361) with zero accumulator and count, an empty buffer and fixed subkeys. It assumes valid buffers and exclusive ownership of the live context. The model's sizeMax parameter denotes the host maximum representable call length.

- [Streaming updates](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c#L365-L415) have positive representable lengths. Only the live suffix joins the next input. Splitting the concatenation into full blocks and a new suffix models filling a partial block, processing the bulk input, then storing the tail. Empty mathematical chunks are identities and need no API call.
- [Block processing](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c#L210-L217) XORs four little-endian words into Y and multiplies by H. Lean uses the verified block multiplier and proves that packed-word XOR maps to field addition.
- [Finalization](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c#L234-L257) processes two blocks, even on a block boundary. The count block contains the original byte count, not the padded length. The 32-byte output is the masked accumulator.
- [One-shot processing](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c#L259-L273) takes a nonempty input that fits in one call. The theorem compares that path with all admitted partitions of the same bytes. A stream may span more bytes than one call can represent, subject to the total length bound.

### Boundary cases

| Input | Consequence of the universal theorem |
|---|---|
| No updates | The empty frame is A = 0x80 followed by 31 zeros, then B = 31 zeros followed by 0x01. The tag encodes AH² + BH + F. |
| 31 bytes | The marker fills the last byte of the pending block. |
| 32 bytes | One complete block has been absorbed. Finalization starts a fresh padding block. |
| 33 bytes in chunks of 31, 1 and 1 | The second update fills the first block and the third leaves exactly one pending byte. The result equals the single-call tag. |

These examples illustrate the theorem. They required no additional jobs. The [formal paper](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/qmac_formal.pdf) describes the recurrence and finalization in sections 2.2, 2.3 and 2.5.

## Acceptance and retained evidence

A second internal reviewer who did not write these modules checked the full statement against the [frozen objective](../../../../../Common/Toolchain/Lean4/objectives.json) and source on 2026-12-30. The proof covers the mathematical streaming model. Source correspondence was reviewed. Compiled C equivalence and the later probability bounds are separate claims.

The [workflow](https://github.com/QRCS-CORP/QSC/blob/b74d24b66298f7e3d7d1dafa78c224949370e265/.github/workflows/assurance-qsa-lean-01-streaming.yml) completed on attempt 1 in a single GitHub-hosted Ubuntu 24.04 x86-64 job. The runner verified the compiler digest, the twelve package revisions and both prerequisite archives. It used the pinned Mathlib cache and built the selected imports. It compiled eleven unchanged source dependencies and six streaming modules with warnings treated as errors. The sole registered export checked was QRCS.QMAC.streaming. Neither the earlier export checks nor the seven shared controls ran.

Lean reported only Classical.choice, Quot.sound, propext. The [execution review](Results/evidence-review.json) reconciles the exact type, all 20 [registered inputs](plan.json), all 47 ZIP members, 46 internal checksums and the GitHub artifact digest. The original ZIP has SHA-256

`0c0ad6965922e4d257146525e3fa6c5006960c94eeda1e45ea8f7dd67e1e9439`

From a Linux checkout, verify the retained evidence without running Lean.

```bash
set -euo pipefail
cd Assurance/Components/QMAC/Design/Lean4
sha256sum -c SHA256SUMS
work=$(mktemp -d)
unzip -q Streaming/Results/QSA-LEAN-01_QMAC-03_18282159570.zip -d "$work"
(cd "$work" && sha256sum -c SHA256SUMS)
```

The [live claim register](../claims.json) records the theorem, source identities, prerequisites and disposition.
