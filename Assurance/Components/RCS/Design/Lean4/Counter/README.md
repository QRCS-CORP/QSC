# RCS-03 · Counter consumption and recovery

**Checked exact · 2026-12-31 Eastern · QSA-LEAN-03 · QRCS-LEAN-1.0**

[Theorem](CounterStream.lean) · [Type check](Verify.lean) · [Plan](plan.json) · [Measured commit](https://github.com/QRCS-CORP/QSC/commit/264c23d98cccd8f65611184ce03b440cc0f2321f) · [Run 52905210657](https://github.com/QRCS-CORP/QSC/actions/runs/52905210657) · [Job 163789298904](https://github.com/QRCS-CORP/QSC/actions/runs/52905210657/job/163789298904) · [Evidence review](Results/evidence-review.json) · [Retained archive](Results/QSA-LEAN-03_RCS-03_18304708202.zip)

Each call consumes one counter for every full 32-byte block and one more for a nonempty tail. A call discards any unused pad bytes. When both peers use the same profile, derivation stream, starting cursor and admitted request sequence, the receiver recovers each original payload chunk and both peers finish at the same cursor.

## Admission and accounting

Let N be the 256-bit little-endian counter before a call, T the number of payload bytes since initialization and n the payload length of this call. A checkpoint means `finalize = true`. The tag is separate from the payload. A request records n, the checkpoint flag and the supplied KMAC entry position.

| Profile | Rounds | KMAC position | Checkpoint tag | Round-key elements, scalar / vector |
|---|---:|---|---:|---:|
| RCS-256 default | 14 | 0–135 | 32 bytes | 120 / 30 |
| RCS-256 extended | 22 | 0–135 | 32 bytes | 184 / 46 |
| RCS-512 default | 21 | 0–71 | 64 bytes | 176 / 44 |
| RCS-512 extended | 30 | 0–71 | 64 bytes | 248 / 62 |

[The guard](CtrGuard.lean) accepts exactly when all of the following hold.

- The cipher type, round count and number of round-key elements match the build. The KMAC entry position is within the profile rate.
- T + n ≤ 2^64 − 42. The initialized C count starts at one. At a checkpoint the encoded eight bytes represent T + n + 41, including the 32-byte nonce and the eight-byte length field. AAD does not advance the payload count.
- The required space fits the host's 32-bit or 64-bit `size_t`. For a checkpoint, encryption output or decryption input needs n plus the full tag. Other calls require n. This bounds arithmetic. The caller supplies the actual storage.
- N + ceil(n / 32) < 2^256. The stored successor must fit even after the last partial block.

[The word check](CtrLimbs.lean) reads four little-endian words and combines the top three by bitwise AND. They produce the all-ones word exactly when all three are maximal. In that case the remaining low-word space determines admission. The bound on n implies the block count fits in a single word. [Bytewise increment](CtrBytes.lean) carries through all 32 bytes. The separate low-word lemma establishes that every offset through the endpoint preserves the upper words when the optimized batch guard holds.

## Matching schedules

[Pad generation](CtrPad.lean) takes byte i of a chunk from position i mod 32 of the encryption of counter N + floor(i / 32), serialized in 32 bytes. [The RCS specialization](CtrRcs.lean) uses [RCS-01's transform](../Core/README.md) and [RCS-02's key representation](../Layout/README.md). The two key layouts give identical pad bytes for every stream.

[Execution](CtrCalls.lean) checks each call before drawing bytes. A rejected request stops that execution. This result gives no rollback guarantee for earlier calls. For an admitted [history](CtrHistory.lean), let B be the sum of the individual block charges and L the sum of the payload lengths. Starting at (N, T), the trace contains every integer in [N, N + B) exactly once. The serialized final counter is N + B and the payload count is T + L. Reapplying the pad to the output chunks recovers the complete original list by XOR cancellation. Host widths and key layouts may differ if the entire schedule fits each peer.

## Boundary cases

[The witnesses](CtrExamples.lean) hold for all four profiles, both host widths and both key representations. Starting at N = 2^64 − 1 with T = 0, the lengths [0, 1, 31, 32, 33] and a final checkpoint consume [0, 1, 1, 1, 2] blocks. The first nonempty call carries into the next word. Both peers finish at 2^64 + 4 with 97 payload bytes. The encoded length is 138. One 97-byte call would use four blocks.

| Case with other checks satisfied | Result |
|---|---|
| Maximum N and maximum T, empty checkpoint | Accept with zero counter or payload advance. The checkpoint still requires tag space. |
| Maximum N, one byte | Reject before drawing a block. |
| N = 2^256 − 2, length 32 or 33 | Accept 32 and reject 33. |
| Maximum T, one more byte | Reject the cumulative length. |
| Position equal to the rate, empty call | Reject the entry position. |
| Checkpoint n = SIZE_MAX − tag bytes, then one more byte | The space check fits exactly at the boundary and fails one byte later. |
| No checkpoint, n = SIZE_MAX | The space check alone fits. The other checks still apply. |

## Source correspondence and limits

This is a manual mapping to [QSC 58fcb80](https://github.com/QRCS-CORP/QSC/commit/58fcb80c538a777565c114372eb74ced3dc500fe). The [profile reconciliation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/Design/RECONCILIATION.md) fixes the round selections. Section 4.4 of the [specification](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/rcs_specification.pdf) and section 2.5 of the [formal paper](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/rcs_formal.pdf) describe encrypting a counter before incrementing. QSC enforces a representable successor and applies the paper's single-call accounting at each chunk boundary. The [one-shot reference](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/References/reference.py#L112-L127) and [existing arithmetic model](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/Design/Proofs/counter_model.py) served as review references only.

| Source | Correspondence |
|---|---|
| [Storage selection](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L18-L42), [validation and initialization](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L1979-L2057), [rates](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.h#L188-L197) | [Public fields, widths and capacity](CtrLimits.lean) and [block charge](CtrBase.lean) |
| [Word load](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/intutils.c#L706-L718), [increment](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/intutils.c#L649-L668), [batch bounds](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L365-L520) | Word decomposition, carry and the guarded low-word case |
| [Full blocks and tails](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L1666-L1773), [alternate path](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L521-L600) | Logical pre-increment pads, full-block charges and tail disposal |
| [Final count](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L1788-L1808), [ordinary call](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L2101-L2129), [extended call](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L2190-L2228) | Cumulative payload, pre-transform nonce and checkpoint space |

The [call guards](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L2098-L2210) and [API contract](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.h#L285-L330) require non-null buffers even for an empty payload, sufficient storage, exact in-place use or disjoint ranges, and exclusive context ownership. An empty call still passes the starting nonce to authentication. The counter model takes KMAC positions as inputs and assumes successful authentication where required. The record and release rules remain open under RCS-04. Disjoint ranges across separate contexts remain a caller obligation. This proof establishes neither compiled C or SIMD equivalence nor cryptographic security.

## Hosted verification

Lean 4.37.0 checked `QRCS.RCS.counterStream` against the registered type on GitHub-hosted Ubuntu 24.04. The axiom report contains only `Classical.choice`, `Quot.sound` and `propext`. The run checked 25 pinned inputs, including 11 shared Lean modules and 12 new modules. The runner reused the [toolchain qualification](https://github.com/QRCS-CORP/QSC/actions/runs/52838402273) and checked the retained [RCS-01](https://github.com/QRCS-CORP/QSC/actions/runs/52898953267) and [RCS-02](https://github.com/QRCS-CORP/QSC/actions/runs/52901501224) evidence. It ran no earlier exports, toolchain controls or native tests. Only Lean and its standard library were required for this proof.

The downloaded [artifact 18304708202](https://github.com/QRCS-CORP/QSC/actions/runs/52905210657/artifacts/18304708202) matches the upload digest and the retained ZIP. All 57 internal checksums verified. The [claim record](../claims.json) includes the full proposition, source pins, review role and limitations. A second internal Codex reviewer inspected the model and source mapping. No unresolved discrepancies remain within this objective. This is internal engineering acceptance.

**Archive SHA-256** `fc069273e33e4bdc0e077bf147db7c42714232473f31524a80b601cabf40b8de`
