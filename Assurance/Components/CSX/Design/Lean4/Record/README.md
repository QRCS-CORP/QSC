# CSX-04 · Authenticated record semantics

**Checked exact · 2026-12-31 Eastern · QSA-LEAN-04 · QRCS-LEAN-1.0**

[Theorem](RecordSemantics.lean) · [Type check](Verify.lean) · [Plan](plan.json) · [Measured commit](https://github.com/QRCS-CORP/QSC/commit/9e6f129ef60fd7283f15d6972b4febe0e3505c1a) · [Run 53034496314](https://github.com/QRCS-CORP/QSC/actions/runs/53034496314) · [Job 164218698401](https://github.com/QRCS-CORP/QSC/actions/runs/53034496314/job/164218698401) · [Review](Results/evidence-review.json) · [Retained artifact](Results/QSA-LEAN-04_CSX-04_18357279641.zip)

## Claim and conditions

For CSX-512/20 and CSX-512/40, matching peers recover the original plaintext for every admitted schedule ending at a successful checkpoint. Their authenticated bytes, counter, cumulative length and KMAC state agree after every prefix, including a prefix ending before a checkpoint.

Both peers need the same initial live state, derived bytes, profile and deterministic primitive functions. They can use different supported host widths if the schedule fits both. Fix or independently authenticate the order, AAD lengths, chunk lengths and checkpoint flags. A decoder needs that schedule to locate fields. Valid buffers and a full readable 64-byte tag at each checkpoint are preconditions of the C interface.

## Authenticated bytes

| Event | Bytes passed to KMAC in call order |
| --- | --- |
| Empty associated data | None |
| Nonempty associated data | Data followed by its unsigned 32-bit little-endian byte length |
| Nonfinal payload | 16-byte little-endian counter before transformation, then ciphertext |
| Checkpoint payload | The same two fields, then the updated cumulative payload byte count in 8 little-endian bytes |

[Framing](RecFrame.lean) and [decoding](RecDecode.lean) prove the round trip and its converse. For one schedule and starting cursor, equal transcript bytes imply equal event lists. [State updates](RecState.lean) prove that separate KMAC calls absorb exactly this framing. The tag follows ciphertext on the wire and does not re-enter the authenticated transcript.

## Finalization and continuation

[Absorption](RecMac.lean) maintains the partial block at the 72-byte rate. [Finalization](RecFinish.lean) appends the bytes `02 00 02` for the encoded output size of 512 bits. The domain byte is `04` and the last byte carries the high padding bit. The first 64 bytes of the state after squeezing supply the tag. The context retains that state and empties the partial buffer. The next call continues from this state, the advanced counter and the cumulative payload count.

[Comparison](RecTag.lean) relates the full-width XOR and OR accumulator to byte equality. [Paired steps](RecStep.lean) and [histories](RecHistory.lean) establish matching transcripts and recovery by induction over the schedule.

## Rejection and plaintext quarantine

| Outcome | Modeled transform | Caller responsibility |
| --- | --- | --- |
| Nonfinal success | Returns plaintext before tag verification | Hold these bytes privately |
| Checkpoint success | Verifies the tag before writing current plaintext and retains the new state | Release the pending and current bytes in order |
| Tag mismatch on an admitted checkpoint | Leaves the current output unchanged and disposes of the context | Discard all pending plaintext and stop |
| Payload admission failure | Rejects before changing the output or context | The modeled caller discards pending bytes and stops |

[Caller release](RecRelease.lean) proves that a mismatched checkpoint after any accepted prefix releases no additional bytes. Earlier verified releases remain valid. Callers must enforce quarantine themselves. The model follows the defensive disposal branch for oversized associated data. A C build with active assertions can stop earlier on this invalid input.

## Boundary cases

- [Explicit histories](RecExamples.lean) cover empty and two-byte AAD, a nonfinal byte held until the next successful checkpoint, a full-width mismatched tag after a nonfinal byte and two consecutive nonempty checkpoints. The last case advances the counter and total from (0, 0) to (1, 1) and (2, 2) with the actual retained state at each step.
- Zero-length payloads and counter exhaustion exercise rejection. At pending lengths 69, 70 and 71 the output-length encoding fills a block and leaves zero, one and two bytes respectively. At length 68 the domain and high bit combine into `84` in the last byte.

## Correspondence and evidence

The [runner](run.py) binds the input files to the frozen source and checks the [MAC update](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L714-L717), [finalization and disposal](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L916-L942), [associated data](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L1028-L1054), [public transforms](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L1086-L1245) and [comparison](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/intutils.c#L841-L856). It checks [KMAC](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4693-L4719), [Keccak update and squeeze](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4102-L4188), [padding](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L1278-L1345) and the [independent reference](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/CSX/References/reference.py#L109-L160).

The job checked 42 clauses in one registered theorem. All 14 Lean modules completed with warnings treated as errors. The reported axioms were `propext`, `Classical.choice` and `Quot.sound`. The [CSX-03 record](../Counter/README.md) supplies the retained prerequisite. [Stream dependencies](RecStream.lean) contain the selected definitions and supporting lemmas. The job excluded earlier registered exports, their examples and the seven shared qualification controls.

The downloaded archive matched GitHub's SHA-256 digest `ff3544c61322c68a70a9d56ada9ff7b0d45af3fec6f064701c5f53011bcba286`. Verification covered 39 internal hashes, 16 planned inputs and 12 dependency pins.

This exact result concerns the Lean model. The C mapping uses structural checks and internal review. Primitive internals, compiled-code equivalence, physical erasure, timing, freshness, replay prevention and quantitative security bounds remain outside CSX-04.
