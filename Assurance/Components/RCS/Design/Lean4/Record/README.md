# RCS-04 · Record semantics and plaintext release

**Checked exact · 2026-12-31 Eastern · QSA-LEAN-03 · QRCS-LEAN-1.0**

[Theorem](RecordSemantics.lean) · [Type check](Verify.lean) · [Measured plan](plan.json) · [Proof commit](https://github.com/QRCS-CORP/QSC/commit/8b481be32ea26c207e3d5d3aa14ab53e22f76112) · [Run 52908692065](https://github.com/QRCS-CORP/QSC/actions/runs/52908692065) · [Job 163800636154](https://github.com/QRCS-CORP/QSC/actions/runs/52908692065/job/163800636154) · [Evidence review](Results/evidence-review.json) · [Retained archive](Results/QSA-LEAN-03_RCS-04_18306811135.zip)

For every admitted schedule, the receiver recovers the original payload chunks and reaches the same counter and KMAC state as the sender. At each successful checkpoint the caller can release the bytes held since the preceding checkpoint, followed by the current plaintext. A wrong tag leaves the current output untouched, disposes the context and causes the modeled caller to discard pending bytes.

## What the schedule fixes

Both peers agree on the starting cursor and the ordered sequence of AAD lengths, chunk lengths and checkpoint flags. The schedule is fixed for the key domain or independently authenticated. AAD is matching local input. The [decoder](RecDecode.lean) takes the schedule as an input. It checks each field against the [record grammar](RecFrame.lean), consumes the entire transcript and rejects any trailing bytes. Lean proves both directions of the parse criterion. Two event histories with the same schedule, cursor and authenticated bytes are equal. The result does not cover different schedules.

| Call | Bytes absorbed in order | Effect on the cursor |
|---|---|---|
| Empty AAD | None | Unchanged |
| Nonempty AAD | Data then LE32 of its byte length | Unchanged |
| Nonfinal chunk | 32-byte little-endian starting counter then ciphertext | Charge ceil(n / 32) counters and n payload bytes |
| Final chunk | Same fields followed by LE64(T + 41), then KMAC finalization | Same charge as a nonfinal chunk |

Here n excludes the tag and T counts cumulative payload bytes through the current call. The length field accounts for the initial count of one, 32 nonce bytes and eight length bytes. AAD has its own length field. Each admitted AAD input has at most 2^32 − 1 bytes. Empty chunks still authenticate a counter. An empty checkpoint can release held plaintext without consuming another counter.

## State agreement and continuation

The [state model](RecState.lean) uses the [RCS-03 counter guard and pad](../Counter/README.md) and takes the current KMAC position from the occupied buffer. Lean proves that on a live context the sequence of guards is equivalent to arithmetic checks using only the schedule, profile, starting cursor and both host widths. This permits 32-bit and 64-bit peers with different supported round-key representations.

The sender generates ciphertext and authenticates it with the original counter. The receiver authenticates the received ciphertext. [Paired execution](RecHistory.lean) proves that the histories agree on every frame, the recovered payload events and the full final state. Applying the theorem to any admitted prefix gives the corresponding intermediate state. A separate replay folds the concatenated fields of each event and applies the scheduled finalizations. Absorbing fields one at a time yields that same state.

| Profile | Rounds | Rate in bytes | Full tag in bytes | Right encoding of tag bits, hexadecimal |
|---|---:|---:|---:|---|
| RCS-256 default | 14 | 136 | 32 | 01 00 02 |
| RCS-256 extended | 22 | 136 | 32 | 01 00 02 |
| RCS-512 default | 21 | 72 | 64 | 02 00 02 |
| RCS-512 extended | 30 | 72 | 64 | 02 00 02 |

[Absorption](RecMac.lean) XORs each full rate block into the byte state and applies the common permutation. [Finalization](RecFinish.lean) proves the source split when the three-byte right encoding fills or crosses the rate boundary. With three, two or one slots free, the remaining bytes after that block are respectively empty, `02` or `00 02`. The domain byte `04` and closing bit `80` combine as `84` when one slot remains after encoding. Both tag lengths fit in a single squeeze. The next call starts with the post-squeeze lanes and an empty pending buffer.

## Verification and caller policy

[Tag verification](RecTag.lean) splits the delivery at the scheduled payload length and accumulates the bytewise XOR differences by OR. The accumulator from zero is zero exactly when the byte strings agree. [Receiver execution](RecStep.lean) branches on this comparison before transforming a final payload. Readable full tags are a caller precondition.

| Outcome | Cipher context and current output | Modeled caller action |
|---|---|---|
| Transform admission denied | Context and output unchanged | Release nothing and discard pending bytes |
| Nonfinal success | Advance the live context and return raw plaintext | Append to quarantine and release nothing |
| Checkpoint accepted | Write current plaintext and retain the post-squeeze state | Release held and current bytes in order, then clear the quarantine |
| Checkpoint tag mismatch | Dispose the context and leave the current output untouched | Release nothing and discard pending bytes |

QSC exposes nonfinal plaintext to its caller. The caller must enforce quarantine. This model chooses to discard pending bytes on preflight denial as well. The proof records no rollback of successful earlier checkpoints. Invalid oversized AAD is a separate disposal branch in the modeled release path.

## Boundary cases

The [history witnesses](RecExamples.lean) and [mixed AAD witness](RecordSemantics.lean) quantify over every profile, arbitrary common keyed lanes, both peer configurations and the shared permutation.

- Empty AAD followed by two AAD bytes, a one-byte nonfinal payload and an empty checkpoint holds the byte until the checkpoint.
- A rejected full-width tag after a successful one-byte nonfinal call leaves the current output unchanged, drops the held byte and disposes the context.
- A one-byte checkpoint followed by an empty checkpoint uses the first squeeze state on the second call. The second checkpoint leaves the cursor at one counter consumed and one payload byte.
- A one-byte chunk at the maximum counter fails admission. The context and current output survive.

## Source correspondence and limits

The following mapping to [QSC 58fcb80](https://github.com/QRCS-CORP/QSC/commit/58fcb80c538a777565c114372eb74ced3dc500fe) is an internal source review. The [profile reconciliation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/Design/RECONCILIATION.md) fixes current round counts. The [formal paper](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/rcs_formal.pdf) and [specification](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/rcs_specification.pdf) describe the single-record design. For exact length encoding and continuation, this proof follows the current source, the [one-shot reference](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/References/reference.py#L112-L127) and the [chained-state review](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/Design/CHAINED-STATE-REVIEW.md).

| Source | Reviewed behavior |
|---|---|
| [RCS initialization and AAD](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L2020-L2089), [key expansion](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L1822-L1949), [KMAC setup](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4693-L4719) | Initial count one, common derived MAC key, empty customization and ordered AAD updates |
| [RCS MAC fields](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L1788-L1821), [integer encoding](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/intutils.c#L728-L752) | Cumulative suffix, profile rate and tag width |
| [Transform guard](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L1979-L2018), [ordinary call](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L2101-L2188), [extended call](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L2190-L2288) | Early denial, original counter, ciphertext, checkpoint and nonfinal outputs |
| [Tag comparison](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/intutils.c#L841-L856), [disposal](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L1953-L1977), [caller contract](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.h#L285-L330) | Complete comparison, bypass of current transform on mismatch and caller quarantine |
| [Keccak update](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4139-L4180), [finalization](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L1278-L1347), [squeeze](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4102-L4127) | Rate blocks, right encoding, domain padding, tag prefix and state retention |

The proof starts from a common derivation stream and keyed state. It quantifies over a shared deterministic permutation on 200 bytes. QSC uses its 24-round Keccak implementation. The theorem does not verify Keccak rounds or keyed initialization internally. Single ownership, valid buffer sizes and aliasing, disjoint encryption ranges, record identity and replay handling are external conditions. Disposal is a logical end state. Compiled C equivalence, physical erasure, timing behavior and the conditional security bounds remain outside RCS-04.

## Evidence

Lean 4.37.0 on public GitHub-hosted Ubuntu 24.04 checked `QRCS.RCS.recordSemantics` against its full registered proposition. The 35 clauses form one objective. The report lists only `Classical.choice`, `Quot.sound` and `propext`. The job checked 33 pinned inputs including 20 imported helper modules and 11 new Lean modules. It reused the [RCS-03 result](https://github.com/QRCS-CORP/QSC/actions/runs/52905210657) and [shared qualification](https://github.com/QRCS-CORP/QSC/actions/runs/52838402273). It ran no earlier objective exports, qualification controls or native tests.

The downloaded [artifact 18306811135](https://github.com/QRCS-CORP/QSC/actions/runs/52908692065/artifacts/18306811135) matches the upload digest. All 73 internal checksums and all 12 dependency pins verified. The [claim record](../claims.json) contains the proposition, source digests, review role and limits. A second internal reviewer inspected the supporting modules against the source. The disposition is internal engineering acceptance for this objective.

**Archive SHA-256** `11aeab048717476d07f7713646a7ea371b90e4931b5ebcc297f24c037bd86e5c`
