# RCS · Lean 4 design analysis

**QSA-LEAN-03 · QRCS-LEAN-1.0 · Frozen revision 1 · 30 December 2026**

**RCS-01 checked exact for all four profiles.** The [core inverse proof](Core/README.md) covers both conversion directions and both block inverse identities for every fixed round-key schedule. RCS-02 through RCS-06 remain open. The [original supporting lemmas](RCS.lean) remain available separately.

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

The expanded schedule consumes E = 32(R + 1) bytes. In `rcs_secure_expand` the squeeze loop uses whole blocks even when only a prefix is copied. The MAC key therefore starts at A = rate × ceil(E / rate). For the 14-round profile, four 136-byte blocks yield 544 bytes, of which 480 supply the schedule. The next 32 bytes supply KMAC.

`profileLayout` computes all four rows, verifies block alignment and bounds the unused remainder. `disjointSlices` proves that every schedule byte precedes every used MAC-key byte. The full objective still needs a bytewise relation between the copied stream and each model slice, including round-key representation, key selection and tag size. Joint pseudorandomness remains a separate premise.

## RCS-03 · counterStream

RCS-01 and RCS-02 are prerequisites. Each chunk costs floor(n / 32) plus one when n has a remainder. The model proves equivalent ceiling division in `ceilingBlocks` and sums the per-call costs in `chunkCounter`. The schedule [0, 1, 31, 32, 33] consumes five blocks. At a counter of 2^64−1 a single block carries into the next limb. At 2^256−1 only a zero charge is admissible.

`counterGuard` proves the source admission condition equivalent to a successor below 2^256, for bounded low and high parts and n below 2^64. `suffixGuard` gives the exact payload cap T ≤ 2^64−42 from the initial count of one and 40 bytes of overhead. `tagCapacity` accounts for the final output size. `xorRecovery` applies to any matching pad, including a tail or a zero-length input.

**Remaining.** Link limb serialization, the high-limb conjunction, actual block generation and tail disposal to the model. Show that matching peers produce identical pads across every permitted schedule. Relate all rejections to the complete state-validity and rate-position checks in `rcs_transform_valid`.

## RCS-04 · recordSemantics

Assume RCS-03. Fix or independently authenticate the ordered AAD lengths, chunk lengths and checkpoint flags. A nonempty AAD call absorbs its bytes and their LE32 length. Omit empty AAD. Absorb the pre-transform 32-byte counter and ciphertext for each chunk, then LE64(T + 41) at each checkpoint. Given the schedule, the decoder takes each known-width field in order and checks the suffix. Even a zero-length payload has a counter field.

Model a nonfinal chunk by adding its bytes to a caller-owned quarantine. `checkpointLaws` establishes the result of the release decision. Matching tags release the held bytes and current chunk with the retained state. A mismatch leaves only a disposed outcome. The C interface can return nonfinal output before the checkpoint. The caller must prevent its use and discard it on failure.

**Remaining.** Prove the decoder is a left inverse, prove agreement of the paired cipher and KMAC states and connect the release decision to actual verification. Include a failed final chunk after a nonfinal call and two successful checkpoints in sequence. Trace continuation through [KMAC finalization](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c). Admission rejection and a mismatched tag have separate semantics.

## RCS-05 · freshSecurity

Assume RCS-02 through RCS-04. Use a single uniform master key, fixed profile and customization, one final call per fresh context and disjoint encryption intervals. Require equal public shapes and unique record identities, including records consuming zero blocks. Exclude challenge decryption and exact replay. Let σ count consumed encryption blocks, v fresh full-tag checks, h genuine tags and t tag bits. Bound time and total encoded bytes as well.

Use D for the joint derivation replacement gap, P for the specific keyed 256-bit block permutation gap and F for the fresh tag-function replacement gap. Require each hypothesis in the shared Keccak environment. Privacy is the absolute difference between correct guessing probability and one half. A real-to-ideal transition costs at most the distinguishing gap of its simulator.

| Target | Conditional upper bound |
|---|---|
| Encryption privacy | D + P + σ(σ−1) / 2^257 |
| First fresh acceptance | D + F + v / 2^t |
| Privacy with rejecting decryption | Sum of the preceding two bounds |

The permutation-to-function step accounts for sampling without replacement at σ distinct positions. Independent pads hide equal-shape payloads. For integrity, simulate rejection of fresh guesses until the first valid one. A consistently sampled full tag on a fresh transcript is uniform, so a union bound charges v / 2^t. Coupling this decryption simulation to the real interface charges at most the fresh-acceptance probability. Cap guessing advantage at one half and probabilities at one. The two reductions conservatively charge D twice when composed.

## RCS-06 · onlineSecurity

The same three prerequisites apply. Fix the schedule through h successful checkpoints and v fresh attempts. Retain the actual state after finalization. Use O for the replacement gap between that keyed online tag interface and a consistent random tag for each distinct admitted history. Histories include their authenticated prefixes and checkpoint boundaries. Enforce replay rejection and quarantine externally. See the [retained-state review](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/Design/CHAINED-STATE-REVIEW.md).

Under these assumptions, the privacy term is unchanged. The target first-fresh-acceptance bound becomes D + O + v / 2^t. Charge the simulator for the σ block queries, key derivation, h + v tag decisions and all prefix bytes processed, including any replayed by the simulator. With two one-byte checkpoints and one fresh check, σ = 2 and the ideal guessing contribution is 2^−t. A one-shot F bound does not supply O.

**Remaining for both games.** Encode the experiments, simulators, consistency and freshness predicates, query bounds and hybrid losses. Prove the couplings and check the typed conclusions separately for each profile. The symbolic expressions carry no concrete primitive estimates or quantum-security claim.

## Supporting proof record

Lean 4.37.0 accepted 14 supporting lemmas in local preflight with warnings treated as errors. The [axiom log](preflight.log) and [scope record](claims.json) identify every declaration and the module digest. The [QSA-LEAN-03 analysis source](RCS.lean) is self-contained with the Lean distribution.

The [shared hosted qualification](../../../../Common/Toolchain/Lean4/Results/README.md) checked seven toolchain controls. The [claim record](claims.json) credits RCS-01 as checked exact. Five objectives remain open under the [frozen register](../../../../Common/Toolchain/Lean4/objectives.json). No native implementation equivalence or independent certification is claimed.
