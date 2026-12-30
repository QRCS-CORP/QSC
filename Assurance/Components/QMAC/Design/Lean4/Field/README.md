# QMAC-01 · Finite-field representation and multiplication

**Checked exact · 2026-12-30 · QRCS-LEAN-1.0**
The public QSC runner checked [QRCS.QMAC.fieldModel](FieldModel.lean) against the [separately registered type](Verify.lean). The theorem has no cryptographic hypotheses. It establishes the arithmetic model for all 32-byte blocks.

[Measured revision](https://github.com/QRCS-CORP/QSC/commit/4cf554102abcc4be7edfc174f0345c78fae253fe) · [Run 52841814861](https://github.com/QRCS-CORP/QSC/actions/runs/52841814861) · [Job 163577108406](https://github.com/QRCS-CORP/QSC/actions/runs/52841814861/job/163577108406) · [Input register](plan.json) · [Evidence review](Results/evidence-review.json) · [Retained artifact](Results/QSA-LEAN-01_QMAC-01_18279385320.zip)

## Proof scope

| Claim | What Lean establishes | Principal proof |
|---|---|---|
| Modulus and field | The polynomial X²⁵⁶ + X¹⁰ + X⁵ + X² + 1 over GF(2) is irreducible. Its quotient is a field with exactly 2²⁵⁶ elements. | [Criterion](Criterion.lean), [FieldProof](FieldProof.lean) |
| Representation | All lists of exactly 32 octets map bijectively to the field. Bit j of byte i gives coefficient 8i + j for i < 32 and j < 8. | [Octets](Octets.lean), [Address](Address.lean), [Bits](Bits.lean) |
| Carryless product | The shift-and-XOR convolution of every two 256-bit inputs equals binary polynomial multiplication before reduction. | [Convolution](Convolution.lean) |
| Canonical reduction | For every 512-bit input, two folds return a value below 2²⁵⁶ whose polynomial is the exact monic remainder. All four word equations agree with that value. | [Reduction](Reduction.lean), [Limbs](Limbs.lean) |
| Block multiplication | Encoding the 32-byte result gives the quotient-field product of the two encoded inputs. | [FieldProof](FieldProof.lean), [export](FieldModel.lean) |

### Why the field argument is noncircular

The proof first establishes the carryless and reduction identities in a quotient **ring**. Each fold changes the polynomial by the high part times the modulus. Its residue is unchanged. The first fold leaves at most ten overflow bits. The second contribution occupies at most the low twenty bits.

[Arith.lean](Arith.lean) contains the two 128-step squaring checks and a multiplication check for the explicit inverse witness. Lean checks these concrete equalities by kernel computation. The first chain identifies X raised to 2¹²⁸. The second returns X after 256 squarings. The inverse shows the half-chain result plus X is a unit in the quotient ring. Since 2 is the only prime divisor of 256, the two facts discharge Mathlib's Rabin criterion. Only then does the proof conclude that the quotient is a field.

### Source correspondence and boundaries

The [QSC source](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c) and [header](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.h) match the baseline blobs in the [inventory](../../../../../Common/Toolchain/Lean4/inventory.json). The profile uses full 32-byte blocks. No message, key, nonce or randomness assumption enters this arithmetic theorem.

| QSC location | Reviewed correspondence |
|---|---|
| [Block input](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c#L210-L217) | Four little-endian 64-bit loads correspond to 32 octets with byte zero least significant. The coefficient theorem includes both endpoint bits, 0 and 255. |
| [Product selection](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c#L190-L201) | Both paths require the same carryless product. The proof uses its mathematical convolution. It does not interpret the portable or hardware instructions. |
| [Reduction](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c#L149-L184) | The word model combines adjacent limbs for shifts 2, 5 and 10. Right shifts 62, 59 and 54 of limb seven supply the overflow. Only output word zero receives the second correction. |
| [Retained reference](../../field_model.py) | The reference uses the same low mask 0x425 and two folds. Its earlier 512 basis checks are historical evidence. The Lean theorem quantifies over all 512-bit inputs. |

The domain includes zero, one, the highest single input bit and all-one words. As boundary examples, the all-zero block represents zero, byte zero equal to 1 with the rest zero represents one, and a high bit in byte 31 times the element X reduces to 0x425. The latter represents X¹⁰ + X⁵ + X² + 1. Input X⁵¹¹ exercises the second fold. All admitted inputs have a defined result. The block type excludes all lengths other than 32 bytes.

**Review.** Codex performed collaborative internal proof engineering and evidence review on 2026-12-30. The review found no unresolved discrepancy within QMAC-01. The result covers the mathematical operation and its explicit limb model. It leaves compiled C equivalence, memory safety, instruction semantics, timing, framing, streaming and authentication bounds separate. This review grants no third-party certification or public security rating.

## Execution and retention

The [workflow](https://github.com/QRCS-CORP/QSC/blob/4cf554102abcc4be7edfc174f0345c78fae253fe/.github/workflows/assurance-qsa-lean-01-field.yml) used one GitHub-hosted Ubuntu 24.04 x86-64 job on attempt 1. It reused [qualification 52838402273](https://github.com/QRCS-CORP/QSC/actions/runs/52838402273) without running the seven controls. The job verified the compiler checksum and the twelve locked package revisions. It used the Mathlib cache for the selected imports and built them in the pinned VCVio workspace. All 11 modules compiled with warnings treated as errors. The transitive axiom report listed only Classical.choice, Quot.sound, propext.

The review matched every measured input, GitHub's artifact digest, all 34 ZIP members and all 33 internal hashes. The untouched [archive](Results/QSA-LEAN-01_QMAC-01_18279385320.zip) has SHA-256

`6ee052796b202682a40a02ecb3d3fcfd05e38b976ced914851d9bd84f4df6fae`

The [live claim record](../claims.json) contains the full proposition, source hashes, review and limits. To verify the retained files without a rerun, use the following commands from the QSC checkout on Linux.

```bash
set -euo pipefail
cd Assurance/Components/QMAC/Design/Lean4
sha256sum -c SHA256SUMS
archive=Field/Results/QSA-LEAN-01_QMAC-01_18279385320.zip
work=$(mktemp -d)
unzip -q "$archive" -d "$work"
(cd "$work" && sha256sum -c SHA256SUMS)
```

The archive includes the exact proof sources, registered type, dependency lock, tool versions, build log, commands and individual Lean logs. The frozen register remains unchanged. QMAC-02 through QMAC-05 remain open.
