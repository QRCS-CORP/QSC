# QSA-LEAN-11 · cSHAKE, KMAC and KMACXOF

**Checked exact** · QRCS-LEAN-1.0 · 1 January 2027 · Internal design assurance

The public QSC runner checked 14 exact propositions and all 16 new examples. Six outputs also matched NIST samples. No unapproved axioms or compiler warnings appeared in the accepted run.

[Measured revision](https://github.com/QRCS-CORP/QSC/commit/2e32fa16577051ba5670dca04c9421fd0e315a69) · [Successful job](https://github.com/QRCS-CORP/QSC/actions/runs/53199627693/job/164743526538) · [Frozen statements](plan.json) · [Evidence review](Results/evidence-review.json) · [Checksums](Results/SHA256SUMS)

## Checked propositions

| ID | Proposition | Lean declaration |
|---|---|---|
| L11-01 | Recover left and right integer encodings with positive minimal width for all values below 2^64. | [integerEncoding](SpEncoding.lean) |
| L11-02 | Recover encoded byte strings and consecutive name and customization fields in front of any suffix. | [stringFraming](SpEncoding.lean) |
| L11-03 | Prove minimal zero alignment, preservation of the rate and data, and independent final padding. | [bytePadding](SpEncoding.lean) |
| L11-04 | Prove the exact two-branch cSHAKE absorption transcript and empty pending buffer for any state operation. | [initialization](SpCshake.lean) |
| L11-05 | Bind cSHAKE to the concrete SHAKE fallback, the named sponge and the SCB v1.d initialization transcript. | [specialization](SpCshake.lean) |
| L11-06 | Prove output length, consistency of all output prefixes and first-block agreement. | [csOutput](SpCshake.lean) |
| L11-07 | Bind the KMAC name and independent key preamble to the ordered updates and both block boundaries. | [keySetup](SpKmac.lean) |
| L11-08 | Show arbitrary message partitions and the final trailer produce the named cSHAKE state and padded bytes. | [macStreaming](SpKmac.lean) |
| L11-09 | Connect both KMAC variants to 24-round Keccak squeezing after incremental finalization. | [macConcrete](SpKmac.lean) |
| L11-10 | Prove both output lengths, KMACXOF prefix consistency and zero-length results. | [macOutput](SpKmac.lean) |
| L11-11 | Show equal padded headers determine both fields and equal key blocks determine the key within the size domain. | [fieldBinding](SpFields.lean) |
| L11-12 | Recover the fixed-output message and count and distinguish positive fixed requests from XOF input bodies. | [lengthBinding](SpFields.lean) |
| L11-13 | Prove the 32-bit and 64-bit byte-count guards and the respective right-encoding buffer bounds. | [hostBounds](SpFields.lean) |
| L11-14 | Prove trailer placement, exact-fill and cross-block arithmetic for all legal buffer positions. | [trailerSplit](SpFields.lean) |

## Execution and evidence

| Public run | Result | Original archive | Verified member digests |
|---|---|---|---:|
| [53199443456](https://github.com/QRCS-CORP/QSC/actions/runs/53199443456) | failure | [18424228954](Results/QSA-LEAN-11_18424228954.zip) | 45 |
| [53199627693](https://github.com/QRCS-CORP/QSC/actions/runs/53199627693) | success | [18425631314](Results/QSA-LEAN-11_18425631314.zip) | 49 |

[Revision 1](https://github.com/QRCS-CORP/QSC/actions/runs/53199443456) stopped at two arithmetic proof obligations in SpFields.lean. Lean treated the length of a local abbreviation and its expanded expression as separate variables. Revision 2 used the same expression in each goal and its hypotheses. All fourteen registered proposition types, the model definitions and the example data were unchanged. The first job reached neither the example driver nor the statement verifier. The second job completed both once. Earlier qualification controls and construction objectives were excluded.

Both original Actions archives were downloaded and checked against their GitHub SHA-256 digests. Every file listed in each hosted manifest was checked. The successful job used Lean 4.37.0 with warnings as errors on Ubuntu 24.04 x86-64. The runner checked the compiler archive digest, the pinned workspace, all twelve dependency revisions and the identity of the retained qualification, SCB-01 and QSA-LEAN-10 evidence. The twelve imported Lean modules were compiled solely as dependencies. The verification file checks each new declaration against its full type and records the transitive axiom report. Only propext, Classical.choice and Quot.sound were allowed.

## Specification and scope

The [SP 800-185 definitions](https://doi.org/10.6028/NIST.SP.800-185) in sections 2.3, 3 and 4 are instantiated for whole bytes and QSC's representable length fields. The model calls the [QSA-LEAN-10 Keccak-f[1600] specification](https://github.com/QRCS-CORP/QSC/tree/99f5ea825926236f35f3be865198b963453d2cf5/Assurance/Common/Toolchain/Lean4/Keccak) with 24 rounds. All three functions use the same permutation and rate for a given profile.

| Profile | Rate in bytes | Capacity in bits | Scope |
|---|---:|---:|---|
| cSHAKE128, KMAC128, KMACXOF128 | 168 | 256 | SP 800-185 |
| cSHAKE256, KMAC256, KMACXOF256 | 136 | 512 | SP 800-185 |
| cSHAKE512, KMAC512, KMACXOF512 | 72 | 1024 | QSC extensions |

The integer encoders use a minimal positive number of big-endian digits. Left and right encodings put the width at opposite ends. String encoding prefixes the bit count. Byte padding prefixes the byte rate and fills only an incomplete block with zeros. At a common rate, equal padded customization headers determine both original fields and equal padded key blocks determine the key within the stated domain.

cSHAKE selects SHAKE and suffix 0x1f when both the function name and customization are empty. Otherwise it absorbs the jointly padded name and customization, then the message with suffix 0x04. The concrete proof includes the SCB v1.d name and initialization bytes. Longer requests preserve the shorter output prefix.

KMAC uses the four ASCII bytes KMAC as its function name. A separately padded key precedes the message. Fixed-output KMAC appends the right encoding of eight times the requested byte count. KMACXOF appends 00 01 for every request. The proofs cover all partitions of the message, including empty chunks, and show that the last field can end before, at or across the block boundary. Both paths give empty output for a zero-byte request. For a positive representable fixed request, the two input bodies differ. This is a property of the encoding. It supplies no claim about distinct tags.

## Source correspondence

The runner checked the Git blob identities of [sha3.c](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c) and [sha3.h](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.h) against the original QSC design baseline. This mapping is an internal source review.

| Lean operation | QSC correspondence |
|---|---|
| leftEncode, rightEncode, encodeString | keccak_left_encode and keccak_right_encode, with the prescribed byte-to-bit conversions |
| header, custom_eq | qsc_keccak_absorb_custom with separate rate, name length, name, customization length and customization updates |
| cshake, beginXof | qsc_cshake_initialize, qsc_cshake_squeezeblocks and the three one-shot wrappers |
| setup, keyBlock | qsc_kmac_initialize and qsc_keccak_absorb_key_custom, with independent alignment of both preambles |
| macEnd, trailerSplit | qsc_kmac_update, qsc_kmac_finalize and qsc_keccak_finalize, including the clean block after an exact fill |
| kmacXof | keccak_kmac_xof_compute and qsc_kmac_xof128_compute, qsc_kmac_xof256_compute and qsc_kmac_xof512_compute |

The 32-bit and 64-bit host guards apply to the name, customization, KMAC key and fixed-output byte counts converted to bits. For these fields the maximum is floor(SIZE_MAX / 8). The ordinary message length and XOF output count require representable buffers. The C mapping assumes valid contexts, required pointers even for zero lengths, and readable or writable spans. Optional name and customization pointers may be null for zero-length fields.

The model reads from a state after the last padded block is permuted. QSC can defer that permutation until output is read. The comparison concerns output bytes. No terminal-state equivalence is claimed for zero-length requests. QSC's separate qsc_cshake_update helper absorbs data directly and permutes partial input, so it is excluded from the SP 800-185 streaming claim.

## Example evidence

The new example driver is independent of the proof import graph. A Python encoder constructed the transcripts separately and called only the retained reference sponge. No earlier Keccak examples ran. Numeric output values for the first six tests were checked against the published examples below.

| Cases | Inputs and comparison |
|---|---|
| c128, c256 | [NIST cSHAKE samples 1 and 3](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/cSHAKE_samples.pdf) |
| k128, k256 | [NIST KMAC samples 1 and 4](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/KMAC_samples.pdf) |
| x128, x256 | [NIST KMACXOF samples 1 and 4](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/KMACXOF_samples.pdf) |
| fallback128, fallback256, fallback512 | Both fields empty, requesting one byte beyond the first block. The first two also use hashlib. |
| named512, custom512 | Exactly 72 and 73 bytes before customization alignment, with 71- and 72-byte messages |
| k512a, k512b, k512c | Exactly aligned key block and 68-, 69- and 70-byte messages with a three-byte fixed trailer |
| x512a, x512b | A two-byte trailer fills the rate block. The same transcript produces 73- and 147-byte prefixes. |

## Limits

Lean checks the byte specifications and their functional relationships. Existing security assumptions remain open. This phase assigns no security-bit rating and makes no claim about arbitrary bit strings, C or SIMD refinement, malformed inputs, cleanup, side channels or independent certification.
