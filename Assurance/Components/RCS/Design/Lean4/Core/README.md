# RCS-01 · Two-sided inverse of the 256-bit block transform

**Checked exact · 2026-12-30 Eastern · QSA-LEAN-03 · QRCS-LEAN-1.0**

For every profile, every fixed round-key schedule K and every 32-byte block b, Lean proves both **Dₖ(Eₖ(b)) = b** and **Eₖ(Dₖ(b)) = b**. The theorem covers a flat byte model and an eight-column state model. The two forward computations agree. The proof requires no assumption that a layer is reversible and no assumption about how K was sampled.

[Theorem](CoreInverse.lean) · [Registered type](Verify.lean) · [Plan](plan.json) · [Measured revision](https://github.com/QRCS-CORP/QSC/commit/ff1819fea707a5f09c924fe681a9d05b425cd49b) · [Run 52898953267](https://github.com/QRCS-CORP/QSC/actions/runs/52898953267) · [Job 163768751315](https://github.com/QRCS-CORP/QSC/actions/runs/52898953267/job/163768751315) · [Evidence review](Results/evidence-review.json) · [Retained archive](Results/QSA-LEAN-03_RCS-01_18303341496.zip)

## Profiles and key order

Each schedule contains exactly R + 1 blocks of 32 key bytes. This is the mathematical input to the block transform. Deriving that sequence from key material belongs to RCS-02.

| Profile | R | Whitening key | Interior key indices | Final key | Key blocks |
|---|---:|---:|---|---:|---:|
| RCS-256 default | 14 | 0 | 1–13 | 14 | 15 |
| RCS-256 extended | 22 | 0 | 1–21 | 22 | 23 |
| RCS-512 default | 21 | 0 | 1–20 | 21 | 22 |
| RCS-512 extended | 30 | 0 | 1–29 | 30 | 31 |

The [QSC round constants](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L7-L16) and [profile reconciliation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/Design/RECONCILIATION.md) determine the four counts. The [formal paper, sections 2.1–2.3](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/rcs_formal.pdf) describes the wide state and the row offsets. The [specification 1.0g](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/rcs_specification.pdf) describes the final omission of MixColumns. Its 22/30 counts correspond to the current extended profiles. The current defaults use 14/21. The original documents and the historical QSA-04 disposition are unchanged.

## From bytes to the round loop

1. [Layout](RcsLayout.lean) proves the conversions in both directions for the [32-byte block](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.h#L149-L152). Byte 4c + r is row r of column c. Division and remainder by four recover both indices. [ShiftRows](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L963-L980) reads column (c + s) mod 8 at offsets s = 0, 1, 3, 4. The inverse reads (c + 8 − s) mod 8. The two 16-byte halves belong to one state.
2. [Byte arithmetic](RcsByte.lean) and [substitution](RcsSub.lean) model the [reference byte function](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/References/reference.py#L75-L96) with eight shift-and-add steps per product, reduction modulo 0x11B, exponent 254 with zero mapped to zero, and the affine map with constant 0x63. The inverse undoes the affine map first. Lean's kernel checks the field inversion identity and both affine identities over the 256 byte values. The addition chain for exponent 254 implements the reference's repeated-power formula. That source mapping is reviewed manually.
3. [Columns](RcsColumns.lean) uses the cyclic rows of the reference matrix beginning with 02, 03, 01, 01. The proof derives the square of this matrix from XOR linearity of multiplication by X. Applying that square twice gives the identity. The third power therefore inverts the matrix on either side for all four-byte columns. The [bitsliced implementation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L1010-L1053) uses bitplanes, rotations, XOR and reduction to express the same byte operation.
4. [Round operations](RcsRound.lean) combine substitution, row shifts, column mixing and key XOR. The last round omits mixing. Its inverse removes the key, undoes the row shifts and inverts substitution. Interior inverses also undo mixing immediately after removing the key.
5. [Schedule induction](RcsSchedule.lean) establishes both identities for whitening followed by any number of interior rounds. The explicit reverse computation uses the same schedule in reverse index order. It undoes the last round first and whitening last. This follows the ordering of [the QSC forward loop](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L1055-L1104). RCS uses the forward transform to form counter-mode keystream blocks. The inverse here is a mathematical witness.
6. [Flat byte loop](RcsReference.lean) reads byte 4 × ((c + s) mod 8) + r and indexes keys directly, following [reference.py](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/References/reference.py#L99-L110). Lean relates each prefix to the corresponding state and then proves the final blocks agree. Both Lean descriptions use the same concrete substitution and field expressions. The theorem checks the representations and key order within Lean. Mapping the Python and [C substitution circuit](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L652-L932) to the model remains a manual correspondence review.

## Boundary cases

- Positions 0, 3, 4 and 31 correspond to (column, row) pairs (0, 0), (0, 3), (1, 0) and (7, 3). The conversion identities quantify over all 32 positions.
- A prefix of zero interior rounds applies key 0 alone. All-zero and repeated keys are admissible. For every profile the theorem also constructs a schedule with different first and last keys.
- For any fixed key, choose the input whose substituted and shifted columns are 01 00 00 00. Before XOR, the final round retains leading byte 01 while a full round gives 02. The theorem proves these round functions differ for each key. In particular, using the full round for both operations would fail this requirement.

## Evidence and limits

The single public Ubuntu 24.04 job used Lean 4.37.0 with warnings treated as errors. The [qualified workspace](https://github.com/QRCS-CORP/QSC/actions/runs/52838402273) supplied the toolchain and 12 dependency pins. The proof imports bundled Std. No previous construction export, qualification control or native test ran. The original standalone supporting file stayed outside this import graph.

The evidence check matched the commit and workflow, the source blobs, the reference and profile reconciliation digests, all 11 plan inputs and the exact registered type. All 9 modules compiled. The transitive dependency report lists only `propext`, `Classical.choice` and `Quot.sound`. The original [artifact 18303341496](https://github.com/QRCS-CORP/QSC/actions/runs/52898953267/artifacts/18303341496) has 30 members and 29 verified internal checksums. Its SHA-256 is `3d72b3eca59ef87098dd78ee38402e467bb07486dee630497f8c7aef26d8cec8`. The retained copy preserves the original artifact bytes independently of Actions retention.

Codex performed internal proof engineering and evidence review on 2026-12-30 Eastern. A second internal Codex reviewer who did not author the modules checked the proposition, model, profile mapping and witnesses. No material discrepancy remains for RCS-01. This is an exact mathematical result for a fixed schedule. It establishes no compiled C or hardware equivalence, timing property, pseudorandomness, authenticated-encryption security or independent certification.
