# RCS · Lean 4 design analysis

**QSA-LEAN-03 · QRCS-LEAN-1.0 · Frozen revision 1 · 30 December 2026**

**RCS-01 through RCS-04 checked exact. RCS-05 checked conditional.** The [block inverse](Core/README.md), [key layout](Layout/README.md), [counter stream](Counter/README.md) and [record semantics](Record/README.md) proofs cover all four profiles. The [fresh-context security proof](Fresh/README.md) gives conditional privacy and integrity bounds for those profiles. RCS-06 remains open. The [original supporting lemmas](RCS.lean) are retained separately.

## Profiles and evidence

The [source](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c) and [header](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.h) at QSC revision 58fcb80 match the QSA-04 source blobs at 6b9f223. John G. Underhill's [formal paper, sections 2 and 6](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/rcs_formal.pdf) and [specification 1.0g](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/rcs_specification.pdf) describe historical round conventions. This analysis adopts the current [profile reconciliation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/Design/RECONCILIATION.md). All four profiles use full 24-round KMAC. The 512-bit variant uses the extended QSC Keccak configuration.

| Profile | Rounds | Key and tag bytes | Rate | Round-key interval | MAC-key interval |
|---|---:|---:|---:|---|---|
| RCS-256 default | 14 | 32 | 136 | [0,480) | [544,576) |
| RCS-256 extended | 22 | 32 | 136 | [0,736) | [816,848) |
| RCS-512 default | 21 | 64 | 72 | [0,704) | [720,784) |
| RCS-512 extended | 30 | 64 | 72 | [0,992) | [1008,1072) |

The [QSA-04 evidence](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/README.md) records 26 implementation profiles, 1,040 vector executions, 2,912 reference records and nine Z3 obligations. These records help identify the model and do not close any Lean objective. The historical design claim is held.

## RCS-01 · coreInverse

[QRCS.RCS.coreInverse](Core/CoreInverse.lean) proves the 32-byte transform and its explicit inverse cancel in either order under every fixed schedule of R + 1 round keys. The proof uses the concrete Rijndael byte substitution and column matrix. Byte 4c + r occupies row r in column c. Row offsets are 0, 1, 3 and 4 across all eight columns.

Whitening uses key 0. The first R − 1 rounds include MixColumns. The final round substitutes and shifts bytes and adds key R without column mixing. The [flat reference model](Core/RcsReference.lean) agrees with the column model at every interior prefix and at the output. Lean also establishes that the final and interior round functions differ for any fixed key.

The [review and evidence](Core/README.md) record the mathematical scope, source correspondence and the hosted checks. The permutation proof makes no pseudorandomness or native implementation claim.

## RCS-02 · keyLayout

[QRCS.RCS.keyLayout](Layout/KeyLayout.lean) proves that the extraction loop copies E = 32(R + 1) consecutive bytes beginning at byte zero. Each iteration consumes a full cSHAKE rate block. The KMAC key starts at A = rate × ceil(E / rate), in the next squeeze. The two byte ranges in the profile table are disjoint. Changing bytes outside those ranges leaves both extracted keys unchanged.

The [bytewise proof and evidence](Layout/README.md) cover all four profiles, valid and rejected key lengths, authenticated cSHAKE names, both storage representations and full tag lengths. Separation of positions within one expansion gives no guarantee of joint pseudorandomness.

## RCS-03 · counterStream

[QRCS.RCS.counterStream](Counter/CounterStream.lean) proves that every admitted sequence starting at N uses exactly the consecutive counter values in [N, N + B), where B is the sum of ceil(n / 32) over individual calls. The successor must fit in 256 bits. The cumulative payload limit is 2^64 − 42 bytes. Final calls reserve space for the full tag, including when the payload is empty.

The [proof and evidence](Counter/README.md) connect little-endian carry and exhaustion checks to the RCS block transform and derived keys. For matching admitted schedules, XOR recovers each payload and both peers finish with identical cursors. The theorem takes KMAC entry positions as inputs and leaves authentication and release semantics to RCS-04.

## RCS-04 · recordSemantics

[QRCS.RCS.recordSemantics](Record/RecordSemantics.lean) proves unique decoding under a fixed public schedule and starting cursor. For every admitted history, both peers absorb identical frames and reach the same counter, byte count, post-squeeze state and buffer position. Successful checkpoints release exactly the accumulated plaintext. A rejected transform preserves the context. A mismatched full tag leaves the current output untouched and disposes the context.

The [record proof and evidence](Record/README.md) model caller quarantine explicitly. Nonfinal plaintext can reach the caller before verification. The caller withholds it until success and discards pending bytes on failure. The proof uses a common keyed initial state and a shared permutation. It assigns no security bound to these primitives.

## RCS-05 · freshSecurity

[QRCS.RCS.freshSecurity](Fresh/FreshSecurity.lean) proves the three conditional bounds for a single uniform master key, fixed profile and customization, and one finalized call per fresh context. Adaptive requests must use matching public shapes, disjoint encryption intervals and distinct encryption nonces even for empty records. The receiver excludes exact replay and challenge decryption.

Let D bound joint key replacement, P bound the profile-specific block permutation replacement and F bound the one-shot full-tag KMAC replacement. These premises must hold for the actual simulations in the same Keccak environment. With σ encryption blocks, v checks and t tag bits, define U = D + P + σ(σ−1)/2^257 and J = D + F + v/2^t.

| Quantity | Checked upper bound |
|---|---|
| Encryption privacy | min(1/2, U) |
| First fresh acceptance | min(1, J) |
| Authenticated-encryption privacy | min(1/2, U + J) |

The [games, proof and review](Fresh/README.md) give the resource limits, exact assumptions, checked example and hosted evidence. The expression U + J counts D twice. The primitive gaps remain symbolic. Continuation from a successful checkpoint is outside this fresh-context theorem.

## RCS-06 · onlineSecurity

The same three prerequisites apply. Fix the schedule through h successful checkpoints and v fresh attempts. Retain the actual state after finalization. Use O for the replacement gap between that keyed online tag interface and a consistent random tag for each distinct admitted history. Histories include their authenticated prefixes and checkpoint boundaries. Enforce replay rejection and quarantine externally. See the [retained-state review](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/Design/CHAINED-STATE-REVIEW.md).

Under these assumptions, the privacy term is unchanged. The target first-fresh-acceptance bound becomes D + O + v / 2^t. Charge the simulator for the σ block queries, key derivation, h + v tag decisions and all prefix bytes processed, including any replayed by the simulator. With two one-byte checkpoints and one fresh check, σ = 2 and the ideal guessing contribution is 2^−t. A one-shot F bound does not supply O.

**Remaining for RCS-06.** Formalize the retained-state experiment, prefix consistency, freshness, simulator costs and online reduction. Check the typed conclusions for every profile. The symbolic expressions carry no concrete primitive estimates or quantum-security claim.

## Supporting proof record

Lean 4.37.0 accepted 14 supporting lemmas in local preflight with warnings treated as errors. The [axiom log](preflight.log) and [scope record](claims.json) identify every declaration and the module digest. The [QSA-LEAN-03 analysis source](RCS.lean) is self-contained with the Lean distribution.

The [shared hosted qualification](../../../../Common/Toolchain/Lean4/Results/README.md) checked seven toolchain controls. The [claim record](claims.json) credits RCS-01 through RCS-04 as checked exact and RCS-05 as checked conditional. RCS-06 remains open under the [frozen register](../../../../Common/Toolchain/Lean4/objectives.json). No native implementation equivalence or independent certification is claimed.
