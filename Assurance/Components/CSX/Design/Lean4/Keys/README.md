# CSX-02 · Effective names and key layout

**Checked exact · 2026-12-31 Eastern · QSA-LEAN-04 · QRCS-LEAN-1.0**

[Theorem](KeyLayout.lean) · [Type check](Verify.lean) · [Plan](plan.json) · [Measured commit](https://github.com/QRCS-CORP/QSC/commit/488b35502a3d4e5c1cd71c6a30b923a60190b77a) · [Run 53010227041](https://github.com/QRCS-CORP/QSC/actions/runs/53010227041) · [Job 164137917731](https://github.com/QRCS-CORP/QSC/actions/runs/53010227041/job/164137917731) · [Review](Results/evidence-review.json) · [Retained artifact](Results/QSA-LEAN-04_CSX-02_18349150257.zip)

Lean establishes the byte layout for CSX-512/20 and CSX-512/40. For any 64-byte master key, 16-byte nonce and finite information string, the modeled initializer supplies the specified cSHAKE name, loads the cipher state and passes the second subkey to KMAC. The theorem quantifies over every derivation function and assumes no primitive security property.

## Derivation and extraction

[Name normalization](CsxName.lean) models the zero-filled buffer and bounded copy in [qsc_csx_initialize](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L944-L1001). Empty information selects the 14 ASCII bytes of `CSX512-KMAC512`. Otherwise, copy at most the first 14 bytes and fill any remaining positions on the right with zeros. The [cSHAKE request](CsxInit.lean) uses the master key, the resulting 14-byte name, empty customization and rate 72.

[Two squeeze calls](CsxSqueeze.lean) advance a single stream by a total of 144 bytes. Positions are zero-based and inclusive.

| Stream positions | Count | Use |
|---|---:|---|
| 0–63 | 64 | Cipher key |
| 64–71 | 8 | Unused end of first block |
| 72–135 | 64 | KMAC key, with empty customization |
| 136–143 | 8 | Unused end of second block |

Two streams yield the same extracted pair exactly when they agree at all 128 selected positions. The [independent reference](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/CSX/References/reference.py#L136-L151) requests only 136 bytes. Lean checks that the two full-block copies equal the reference slices of that prefix.

## Initial state

[The word model](CsxLoad.lean) assembles each 64-bit value by shifting and combining eight unsigned bytes. For each of the 16 words and every byte within it, the portable load agrees with the corresponding byte in the four contiguous copies in [csx_load_key](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L889-L916).

| State words | Little-endian source |
|---|---|
| 0–7 | Cipher key bytes 0–63 |
| 8–11 | Fixed csx_info bytes 0–31 |
| 12–13 | Nonce bytes 0–15, the starting counter |
| 14–15 | Fixed csx_info bytes 32–47 |

The [two profile instantiations](KeyLayout.lean) have round counts 20 and 40. The round selector does not enter the derivation request. For the same inputs and generator, both profiles receive the same initial words and KMAC arguments. Keep profile key domains separate as required by the [frozen register](../../../../../Common/Toolchain/Lean4/objectives.json).

## Boundary cases

The proof checks empty input and lengths 1, 13, 14 and 15. The strings `[65]` and `[65, 0]` have the same effective name. With increasing byte labels, the first and last key bytes are 0 and 63 for the cipher, 72 and 135 for KMAC. A constant stream shows why disjoint positions cannot imply unequal or independent values. For each profile a concrete witness uses an all-zero master key, nonce bytes equal to 42, empty information and an illustrative generator that returns increasing labels. This witness instantiates the abstract interface without asserting any cSHAKE test vector.

## Review and execution

The runner checked the [CSX configuration](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.h), [literal arrays](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L30-L43), authenticated initialization, both state loads, [minimum and little-endian helpers](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/intutils.c#L706-L765), [rate and rounds](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.h), [cSHAKE](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4588-L4612), [block output](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4102-L4126), [KMAC initialization](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4698-L4720) and the reference mapping. The [source reconciliation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/CSX/Design/RECONCILIATION.md) distinguishes the historical 40-round specification from the two current authenticated profiles. Both use 24-round Keccak.

One public Ubuntu 24.04 job built six modules under Lean 4.37.0 with bundled Std and warnings treated as errors. It checked the pinned compiler digest, workspace revision, 12 dependency revisions and eight registered inputs. The [shared qualification](https://github.com/QRCS-CORP/QSC/actions/runs/52838402273) was reused. No earlier exports, qualification controls, native tests or reference cases were run.

The separate type check accepted all 22 clauses of `QRCS.CSX.keyLayout` as one objective. The reported dependencies were `propext`, `Classical.choice` and `Quot.sound`. Review matched the original [artifact](https://github.com/QRCS-CORP/QSC/actions/runs/53010227041/artifacts/18349150257) to GitHub's digest and all 23 internal checksums. The archive includes the checksum manifest as its 24th file.

**Artifact SHA-256** `03d5cf2732b7eab74b0f57ee5189c443cc6e9282918c35bd4f17a383651cbe7e`

Codex reviewed the proof and evidence internally. A second internal reviewer checked the statement, model, mapping and witnesses. The [claim record](../claims.json) limits the result to the mathematical layout for valid authenticated inputs. It leaves generator security, independence of the pair, compiled C equivalence, buffer erasure and side channels outside the claim. The historical engineering assessments remain unchanged.
