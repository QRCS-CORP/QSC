# How the four constructions use the shared functions

[Lean 4 assurance](README.md) · [Shared functions](Primitives.md) · [All declarations](Evidence.md#construction-integration)

**All 17 integration statements passed.** Lean checked how each mathematical model selects its input bytes, obtains key material and carries state between operations. For example, both CSX profiles take their authentication key from byte 72 of the same output stream that supplied the cipher key. The authentication key occupies offsets 72 through 135. Starting at byte 64 would include eight bytes the model skips.

## Which function performs each operation?

| Construction | Initial derivation | Subsequent processing |
|---|---|---|
| [QMAC](QMAC.md) | cSHAKE256 uses the nonce as the function name, the master key as data and the supplied customization. | The first 32 bytes supply the field multiplier and the next 32 supply the mask. QMAC evaluates its own polynomial to produce the tag. |
| [SCB](SCB.md) | cSHAKE processes the seed, the name `SCB v1.d` and the supplied information. | SHAKE supplies the workspace stream, SHA-3 commits each pass and SHAKE expands the final result. |
| [RCS](RCS.md) | The profile selects a 17-byte name and a rate. cSHAKE uses the supplied customization. | Complete output blocks supply the round schedule. The next block supplies the KMAC key. |
| [CSX](CSX.md) | Both round counts use QSC cSHAKE512 with the same 14-byte effective name rule and empty customization. | Separate 64-byte slices supply the stream key and the KMAC key. |

## Why the key offsets matter

The block containing the last cipher-key byte may have bytes left over. The two authenticated ciphers start reading the MAC key at the next output block. The intervals below include both endpoints and start at zero.

| Profile | Rate in bytes | Cipher material | Bytes skipped | MAC key | Tag bytes |
|---|---:|---|---|---|---:|
| RCS-256, 14 rounds | 136 | 0–479 | 480–543 | 544–575 | 32 |
| RCS-256, 22 rounds | 136 | 0–735 | 736–815 | 816–847 | 32 |
| RCS-512, 21 rounds | 72 | 0–703 | 704–719 | 720–783 | 64 |
| RCS-512, 30 rounds | 72 | 0–991 | 992–1007 | 1008–1071 | 64 |
| CSX-512, 20 or 40 rounds | 72 | 0–63 | 64–71 | 72–135 | 64 |

For example, the 14-round RCS-256 schedule consumes 480 bytes. Four 136-byte blocks supply 544 bytes, so 64 bytes of that fourth block remain unused. The next 32 bytes supply the MAC key. This determines the exact source of each byte. The [quantitative analysis](Quantitative.md) separately records the assumption about the distribution of the keys.

## What happens at a record boundary?

In a fresh context the model initializes KMAC with empty customization, absorbs the framed record, encodes the requested tag length in bits and finalizes. Lean establishes equality with a complete KMAC call for each record that fits the modeled table.

In a retained context the model initializes the keyed state once. At a checkpoint it reads the tag and keeps the state after the permutation. The next update continues from those lanes. The proof follows the complete history, including the cursor and pending bytes. A caller releases pending plaintext only after successful verification.

## Statement guide

| QMAC result | What was checked |
|---|---|
| [L12-01](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/QmacIntegration.lean) | Each requested byte comes from the named cSHAKE256 response with the original nonce and customization. |
| [L12-02](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/QmacIntegration.lean) | The multiplier and mask reassemble the entire first 64 bytes in order. |
| [L12-03](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/QmacIntegration.lean) | The authentication model and streaming computation use that pair and agree on the polynomial result for every message partition. |

| SCB result | What was checked |
|---|---|
| [L12-04](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/ScbIntegration.lean) | Already encoded addresses enter the sponge once. A permitted read returns the requested prefix. |
| [L12-05](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/ScbIntegration.lean) | The internally framed seed, stream and digest requests agree with cSHAKE, SHAKE and SHA-3. |
| [L12-06](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/ScbIntegration.lean) | The blocks used for workspace lines and the bytes used for final expansion come from the specified streams. |
| [L12-07](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/ScbIntegration.lean) | The output model agrees with the sequence of workspace passes and returns the requested number of bytes. |

| RCS | CSX | Property common to both authenticated ciphers |
|---|---|---|
| [L12-08](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/RcsIntegration.lean) | [L12-13](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/CsxIntegration.lean) | The design and probability models read the same cipher and authentication key material from one finite cSHAKE response. |
| [L12-09](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/RcsIntegration.lean) | [L12-14](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/CsxIntegration.lean) | Updates preserve the state and pending bytes when translated between the record and sponge representations. |
| [L12-10](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/RcsIntegration.lean) | [L12-15](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/CsxIntegration.lean) | At every valid buffer position the length trailer, padding, output and final state agree. |
| [L12-11](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/RcsIntegration.lean) | [L12-16](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/CsxIntegration.lean) | Fresh tags agree with fixed-output KMAC over the exact authenticated frame. |
| [L12-12](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/RcsIntegration.lean) | [L12-17](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/CsxIntegration.lean) | Every represented history preserves the cursor, buffer bound, sponge state and observed tag prefix. |

## Verification record

The [public QSC run](https://github.com/QRCS-CORP/QSC/actions/runs/53202077306) checked the 17 declared types with Lean 4.37.0. The review verified the archive digest, 191 member digests and the approved logical dependencies. The original [source and results record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/README.md) retains the build history.

[Statement register](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/plan.json) · [Reviewed results](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/Results/evidence-review.json) · [Original archive](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/Results/QSA-LEAN-12_18426138992.zip) · [Checksums](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/Results/SHA256SUMS)

## Reading the result alongside the native evidence

All 17 entries here describe relationships between mathematical models. The component reports identify the native builds separately. See the [declaration and run index](Evidence.md#construction-integration) and the [implementation catalogue](../README.md#component-reports). The counts above cover the mathematical review only.
