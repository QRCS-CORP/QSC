# From input bytes to hashes, streams and tags

[Lean 4 assurance](README.md) · [Construction integration](Integration.md) · [Declarations and records](Evidence.md#shared-functions)

**Lean verified 23 exact statements** about the shared Keccak functions. A message can arrive in pieces and still produce the same digest, output stream or tag as one complete input. The proofs explain when a caller can request a longer output and keep the original prefix, and when changing the requested length changes the authenticated input itself.

| Operation | What selects the result | What a longer request means |
|---|---|---|
| SHA-3 | Message and hash profile | The profile fixes the digest length. |
| SHAKE and cSHAKE | Message, profile and any name or customization fields | A longer output starts with exactly the shorter output. |
| KMAC | Key, message, customization, profile **and requested bit length** | A different length changes the encoded input. Verify the tag at the agreed length. |
| KMACXOF | Key, message, customization and profile | The encoded length field stays zero. Longer outputs preserve the prefix. |

## Keccak and the sponge

Keccak operates on 200 bytes. A *rate* is the number of bytes processed per block. The remaining part of the state is the capacity. The sponge mixes each complete input block into the state, applies the permutation and holds any leftover bytes for the next update. Finalization pads the last block before output begins.

**A boundary example.** SHA3-256 and SHAKE256 both process 136 bytes per block. With 135 message bytes, one position remains. The final byte is `86` for SHA3-256 and `9f` for SHAKE256 in hexadecimal. With 136 bytes, padding occupies another block. The two encodings are distinct even at this boundary. This distinction concerns the inputs to the permutation.

| Result | What the proof establishes |
|---|---|
| [L10-01](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Keccak/KeccakLayout.lean) | Converting between 200 bytes and the array of lanes recovers the original state in both directions. The low byte comes first in each lane. |
| [L10-02](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Keccak/KeccakRound.lean) | Rotation and coordinate routing reach the specified destinations. Table accesses stay in range and each round constant enters the specified lane. |
| [L10-03](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Keccak/KeccakPermutation.lean) | The executable schedule agrees with the five reference operations through all 24 rounds, including both byte representations used by the models. |
| [L10-04](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Keccak/KeccakSqueeze.lean) | Output has the requested length. It begins in lane order and advances by one permutation for each additional block. Shorter requests are prefixes. |
| [L10-05](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Keccak/KeccakAbsorb.lean) | Arbitrary updates, including empty chunks, give the same finalized state and output as one padded input. The pending buffer is empty. |
| [L10-06](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Keccak/KeccakAbsorb.lean) | The SHA-3 and SHAKE domain markers give different padded byte strings at the same rate. |
| [L10-07](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Keccak/KeccakModes.lean) | Each profile selects the specified rate, capacity and digest length. |
| [L10-08](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Keccak/KeccakModes.lean) | For all five hash profiles, the digest is the specified length and agrees with the first output block after any valid sequence of updates. |
| [L10-09](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Keccak/KeccakModes.lean) | All three SHAKE profiles preserve output length, prefixes and update equivalence for every finite byte request. |

### Profile map

| Profile | Rate in bytes | Capacity in bits | Output in bytes | QSC mapping |
|---|---:|---:|---|---|
| SHA3-224 | 144 | 448 | 28 | Reference model only |
| SHA3-256 | 136 | 512 | 32 | Native interface |
| SHA3-384 | 104 | 768 | 48 | Reference model only |
| SHA3-512 | 72 | 1,024 | 64 | Native interface |
| SHAKE128 | 168 | 256 | Requested length | Native interface |
| SHAKE256 | 136 | 512 | Requested length | Native interface |
| SHA3-128 | 168 | 256 | 16 | QSC extension |
| SHAKE512 | 72 | 1,024 | Requested length | QSC extension |

The model uses whole bytes and 24 rounds of Keccak-f[1600]. The [implementation report](../Components/Keccak.md) covers the measured QSC paths. The proof of round correspondence addresses the specified sequence of operations. It supplies no estimate of the permutation's cryptographic strength.

## Customization and authentication

cSHAKE accepts a function name and a customization string. Both fields empty select SHAKE. Otherwise, the two length-prefixed strings form an aligned header. KMAC uses the name `KMAC` and follows the header with a separately aligned key. These rules let independent callers construct the same sequence of input bytes.

**A tag-length example.** A 32-byte KMAC tag encodes 256 bits as `01 00 02` at the end of the message. The last byte says the value takes two bytes. A 64-byte tag uses `02 00 02`. KMACXOF always uses `00 01`. The fixed-length inputs therefore differ even if every message byte stays the same.

| Result | What the proof establishes |
|---|---|
| [L11-01](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/SP800185/SpEncoding.lean) | Either integer encoding recovers the original value below 2⁶⁴, using the shortest positive byte width. |
| [L11-02](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/SP800185/SpEncoding.lean) | A parser can recover each length-prefixed string and the consecutive name and customization fields without consuming the following data. |
| [L11-03](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/SP800185/SpEncoding.lean) | Byte padding preserves the rate and data and adds only the zeros needed for alignment. Final domain padding is a separate step. |
| [L11-04](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/SP800185/SpCshake.lean) | Both cSHAKE initialization paths absorb the expected bytes and end with an empty pending buffer. |
| [L11-05](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/SP800185/SpCshake.lean) | The empty fields reproduce SHAKE. Named inputs use the customized sponge, including the SCB v1.d initialization. |
| [L11-06](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/SP800185/SpCshake.lean) | cSHAKE returns the requested number of bytes, preserves shorter prefixes and agrees with the first-block operation. |
| [L11-07](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/SP800185/SpKmac.lean) | The function name and key enter in the prescribed order. Both preambles end on block boundaries. |
| [L11-08](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/SP800185/SpKmac.lean) | Any message partition followed by the trailer reaches the same state as the complete named cSHAKE input. |
| [L11-09](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/SP800185/SpKmac.lean) | Both tag modes read their output from the shared 24-round permutation after incremental finalization. |
| [L11-10](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/SP800185/SpKmac.lean) | Both modes return the specified length, including zero. KMACXOF preserves prefixes across requests. |
| [L11-11](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/SP800185/SpFields.lean) | At a common rate, the aligned header uniquely determines the two fields. The aligned key block uniquely determines the key. |
| [L11-12](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/SP800185/SpFields.lean) | The fixed-output body preserves the message and length. Its encoding differs from the XOF body for every positive representable request. |
| [L11-13](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/SP800185/SpFields.lean) | The model checks size limits and trailer-buffer capacities for 32-bit and 64-bit host counts. |
| [L11-14](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/SP800185/SpFields.lean) | The trailer can stop before, exactly fill or cross the last rate block. Each case has the specified placement. |

The 128 and 256 profiles use rates of 168 and 136 bytes under the byte-oriented [SP 800-185 specification](https://doi.org/10.6028/NIST.SP.800-185). The 512 profiles use QSC's 72-byte rate. Lengths must fit the encoded fields after conversion to bits. The cSHAKE streaming result concerns the modeled input construction. QSC's direct-state update helper has a distinct calling contract.

## Evidence and implementation correspondence

The retained Keccak record includes 17 executable examples, with 12 comparisons to Python's hash library. The customization and tag record includes 16 examples, among them six published NIST samples and two additional SHAKE comparisons. These examples illustrate selected inputs. The 23 general statements above have separate proof records.

- [Keccak review and verification record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Keccak/Results/evidence-review.json) · [Examples and profile correspondence](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Keccak/README.md)
- [cSHAKE and KMAC verification record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/SP800185/Results/evidence-review.json) · [Examples and field correspondence](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/SP800185/README.md)
- [C implementation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c) · [Public interface](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.h) · [Construction-specific uses](Integration.md)

## Reading the result alongside the native evidence

The directory records nine exact statements for the first group and fourteen for the second. Eight statements from the first group retain links to the original job. The corrected L10-01 entry links to the recovery run. See the [declaration and run index](Evidence.md#shared-functions) and the [implementation catalogue](../README.md#component-reports). The counts above cover the mathematical review only.
