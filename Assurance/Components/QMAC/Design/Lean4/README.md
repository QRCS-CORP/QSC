# QSA-LEAN-01 · QMAC

**Lean 4 design analysis · QRCS-LEAN-1.0 · 30 December 2026**

The principal proof obligation is to connect a byte-level message to a distinct formal polynomial before applying a finite-field probability bound. The accompanying [QMAC.lean](QMAC.lean) supplies model lemmas for byte order, framing and partition-independent accumulation. The public runner checked [QMAC-01, the field model](Field/README.md), and [QMAC-02, the framing and polynomial encoding](Framing/README.md). QMAC-03 through QMAC-05 remain open. The sections below distinguish the checked result from the remaining mathematical arguments.

## Profile and source correspondence

Use one secret uniformly sampled 32-byte master key, 32-byte caller-supplied nonces, optional public customization and 32-byte tags. For every new tag the caller supplies a distinct nonce under that master key, even when customization changes. Each derivation uses the nonce as the cSHAKE256 name and the information bytes as customization. Read bytes 0–31 as H and 32–63 as F. The security premise concerns the joint 64-byte result.

The [source](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c) and [header](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.h) define the measured profile. The [formal paper](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/qmac_formal.pdf) supplies the framing and classical security arguments in sections 2.3, 6 and 7. The earlier specification's optional nonce increment is outside this profile.

| Objective and prerequisite IDs | Frozen export under QRCS.QMAC | Source mapping | Current contribution |
|---|---|---|---|
| QMAC-01 · none | fieldModel | qmac_reduce256 and qmac_gfmul256_poly, lines 149–201 | [Checked exact · field, block bijection, convolution, two folds and product](Field/README.md) |
| QMAC-02 · 01 | framing | qmac_compute_final, lines 234–257 | [Checked exact · padding, LE64 count, block sequence and formal polynomial injectivity](Framing/README.md) |
| QMAC-03 · 01, 02 | streaming | qmac_block_update, qsc_qmac_update and finalization, lines 210–217, 365–415 and 234–257 | Buffer occupancy, byte count, alignment and tag equivalence |
| QMAC-04 · 01, 02, 03 | differenceBound | Recurrence and last block, lines 210–217 and 234–257 | Exact counting argument below |
| QMAC-05 · 03, 04 | forgeryBound | qsc_qmac_initialize, lines 325–363, plus the integrating verifier | Conditional experiment and bound below |

The [QSA-05C record](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/QMAC/README.md) lists 28 successful jobs, two CBMC and two BINSEC targets. The source pair matches its earlier baseline at 8d2ed568276a8009cf4bea8181640ee149c71a46. The [field model](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/QMAC/Design/field_model.py) records irreducibility and checks reduction on 512 basis elements. These retained records support correspondence review. They earn no Lean proof credit.

## QMAC-01 · Representation and arithmetic

For a byte vector of length w the integer representation is the sum of byte i times 256^i. The lemmas leWidth, readBound, readAfterWrite and writeAfterRead specialize to w = 32 for blocks and w = 8 for lengths. Thus byte position zero carries the low-order bits. In the polynomial representation bit i is the coefficient of X^i.

Let P = X^256 + X^10 + X^5 + X^2 + 1 and R = P + X^256 over GF(2). A product written L + X^256 U reduces first to L + R U. Its overflow above bit 255 fits in ten bits. Fold that overflow through R once more. The resulting contribution has degree at most 19, which explains why the second fold touches only the low limb. Lean proved irreducibility, the bit and byte representation, carryless convolution and canonical reduction, including agreement with the four output limb equations. The [registered theorem](Field/FieldModel.lean) proves the product identity for every pair of blocks. Native implementation equivalence remains outside this theorem.

## QMAC-02 · Framing and polynomial uniqueness

Let n be the byte count with 0 ≤ n < 2^64. Append a single byte 0x80 and then 31 − (n mod 32) zero bytes. The last block contains LE64(n), 23 zeros and a final 0x01. The result has floor(n/32) + 2 blocks. Equality of two frames implies equality of their last 32 bytes, hence their encoded lengths and their original prefixes. The [registered theorem](Framing/FramingModel.lean) binds both original lengths independently to the 64-bit range.

For blocks B₁ through Bₖ form the formal polynomial Pₘ(X) = B₁ X^k + … + Bₖ X. Its coefficient of X is the length block. Equality of polynomials first recovers n from that coefficient, then k, then all k coefficients including leading zeros. This argument avoids assuming that the degree determines the number of blocks. Lean checked the byte layout, block partition and every coefficient position using the field encoding from QMAC-01. The result concerns formal polynomials. Evaluation at H is a separate operation.

## QMAC-03 · Streaming contract

The model starts at zero with an empty buffer. Each byte increments the count, and filling 32 bytes updates the accumulator and clears the pending list. Instantiate the generic step with horner using field addition and multiplication, i.e. Y becomes (Y + B)H. The final mask adds F. The model tracks natural counts and applies to QSC only within the stated length bound, with representable buffers, valid initialization and exclusive context ownership.

The partitionState and partitionTag statements compare any list of chunks with its flattened byte sequence. The generic result covers field operations without relying on their algebraic laws. The actual bulk C loops still require a correspondence argument, and the Horner fold must be linked to Pₘ(H). The one-shot comparison uses a nonempty message. Streaming permits initialization followed directly by finalization.

| Witness | Framed blocks | Required observation |
|---|---:|---|
| Empty stream | 2 | The first block is 0x80 followed by zeros. The second has only its last byte set to 1. |
| 31 bytes | 2 | The padding marker completes the first block. |
| 32 zero bytes | 3 | The first coefficient vanishes and the length block still determines the message length. |
| 33 bytes split as 31, 1, 1 | 3 | The second update flushes one block and the third leaves one byte pending. |

Writing A and B for the two empty-stream blocks in order, its tag is A H² + B H + F. The emptyFrame statement fixes their bytes.

## QMAC-04 · Exact finite-field bound

Let N = 2^256. For distinct admissible messages with at most d framed blocks each, and a fixed field value Δ, the polynomial Pₘ + Pₘ′ + Δ has degree at most d. It is nonzero because the two positive-power coefficient vectors differ, whereas Δ affects only the constant term. A nonzero field polynomial has at most its degree many distinct roots. A uniform H therefore gives

**Pr[Pₘ(H) + Pₘ′(H) = Δ] ≤ min(1, d/N).**

For a 32-byte limit d = 3, so the bound is informative. The remaining Lean work is to link the exact polynomial model to the field root-count theorem and uniform finite probability.

## QMAC-05 · Conditional authentication argument

In one classical experiment allow up to q new tags and v adaptive full-tag checks. Enforce nonce uniqueness on tagging, the same d bound for all messages, and consistent derivation for repeated (nonce, information) inputs. Only a first valid fresh check counts. Replays of previously returned tuples are excluded. Compare the real derivation to an ideal random function returning an independent uniform pair per distinct input.

Consider a comparison experiment that answers each fresh verification with rejection. Until the first valid fresh check its transcript agrees with the real verification experiment under the same sampled table. At every candidate in the comparison experiment, condition on the public history and the tags disclosed so far. Previous forced rejections convey no additional constraints on the table. This permits a union bound over the first-acceptance events without assuming that actual adaptive verification outcomes are independent.

* At an input with no disclosed tag, the mask is uniform and the candidate succeeds with probability 1/N.
* At a previously tagged input, exactly one mask is consistent with each possible H and the disclosed tag. H remains uniform. A different tag for the same message cannot pass. For a different message the offset is fixed by the two tags and QMAC-04 bounds success by d/N.

With ε denoting the joint derivation PRF advantage, the target is **Pr[first fresh acceptance] ≤ min(1, ε + v d/N)**. One attempt gives **min(1, ε + d/N)**. The reduction uses at most q + v derivation queries and at most (q + v)d block steps plus encoding, table and comparison costs. The bound presumes a verifier that checks every tag byte. The keyed derivation premise, adaptive game coupling and probability accounting must be explicit in the registered theorem. No claim extends to truncated tags, multiple keys or quantum oracle access.

## Supporting proof record

Lean 4.37.0 accepted 15 supporting lemmas in local preflight with warnings treated as errors. The [axiom log](preflight.log) and [scope record](claims.json) identify every declaration and the module digest. The [QSA-LEAN-01 analysis source](QMAC.lean) is self-contained with the Lean distribution.

The [shared hosted qualification](../../../../Common/Toolchain/Lean4/Results/README.md) checked seven toolchain controls. The [frozen register](../../../../Common/Toolchain/Lean4/objectives.json) remains unchanged. The [live claim record](claims.json) credits two of five objectives. Both jobs reused the shared qualification. The framing job used the verified field sources without repeating the field export check. No native implementation equivalence or independent certification is claimed.
