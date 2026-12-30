# QMAC-02 · Message framing and polynomial injectivity

**Checked exact · 2026-12-30 · QRCS-LEAN-1.0**

For any two byte strings shorter than 2⁶⁴ bytes, the serialized frames, ordered block sequences and formal polynomials are each equal if and only if the original messages are equal. This includes the empty string, leading zero blocks and different byte lengths. [QRCS.QMAC.framing](FramingModel.lean) uses the [verified QMAC field encoding](../Field/README.md).

[Measured commit](https://github.com/QRCS-CORP/QSC/commit/bab31967a4f1664a72f6d6c11e00a63ccc2e3b49) · [Run 52843622589](https://github.com/QRCS-CORP/QSC/actions/runs/52843622589) · [Job 163583262785](https://github.com/QRCS-CORP/QSC/actions/runs/52843622589/job/163583262785) · [Full type](Verify.lean) · [Evidence review](Results/evidence-review.json) · [Retained archive](Results/QSA-LEAN-01_QMAC-02_18279995634.zip)

## What the proof establishes

1. **Padding.** For an original length n, append 0x80 followed by 31 − (n mod 32) zero octets. An aligned message receives a full additional padding block.
2. **Length.** Append a separate 32-byte block with LE64(n), 23 zero octets and a final 0x01. Reading its first eight bytes recovers n throughout the admitted domain.
3. **Ordering.** [FrameBytes.lean](FrameBytes.lean) proves that splitting into 32-byte blocks and concatenating their contents preserves every framed byte. The frame has k = floor(n / 32) + 2 blocks.
4. **Coefficients.** [BlockPoly.lean](BlockPoly.lean) places zero-based block i in the coefficient of X raised to k − i, using the QMAC-01 bijection. The constant term and all coefficients above k are zero.
5. **Recovery.** [Framing.lean](Framing.lean) decodes the coefficient of X to recover the original byte length. Equal lengths fix k. Every coefficient then recovers its assigned block, including zero blocks. The original prefix of length n recovers the message.

### Why the length coefficient matters

The empty message and a message of 32 zero bytes have different block counts. Both have the same padding block. The extra first block in the second frame contributes a zero coefficient of X³. The linear coefficients still differ because their byte counts are 0 and 32. The proof uses this count before comparing positions and never assumes that the polynomial degree equals k.

| Original byte count | Padding bytes including 0x80 | Frame blocks | First eight octets of final block |
|---:|---:|---:|---|
| 0 | 32 | 2 | 00 00 00 00 00 00 00 00 |
| 1 | 31 | 2 | 01 00 00 00 00 00 00 00 |
| 2 | 30 | 2 | 02 00 00 00 00 00 00 00 |
| 31 | 1 | 2 | 1F 00 00 00 00 00 00 00 |
| 32 | 32 | 3 | 20 00 00 00 00 00 00 00 |
| 33 | 31 | 3 | 21 00 00 00 00 00 00 00 |
| 2⁶⁴ − 1 | 1 | 2⁵⁹ + 1 | FF FF FF FF FF FF FF FF |

These boundary examples illustrate the universal theorem. They required no separate test jobs.

## Source correspondence and review

The [count and buffer handling](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c#L365-L415) use the original byte count and leave a tail shorter than one block. [Finalization](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c#L234-L250) adds the marker and zero fill, processes the padded block, then writes the length and final marker into a zeroed buffer and processes it. The empty input corresponds to [finalizing an initialized context](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c#L292-L304). The [one-shot API](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c#L259-L273) requires a nonempty message.

The [formal paper](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/qmac_formal.pdf) describes framing and polynomial encoding in sections 2.3, 3.4 and 6.1. The theorem treats the byte count and block count separately, including different lengths that produce the same number of blocks. The [specification](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/qmac_specification.pdf) provides the block recurrence. The source fixes the exact finalization layout.

Internal review on 2026-12-30 included a second reviewer who did not write the five framing modules. The reviewed statement agrees with the [frozen objective](../../../../../Common/Toolchain/Lean4/objectives.json). The conclusion concerns equality of formal polynomials. Different polynomials can agree at a particular field element. Streaming behavior, authentication bounds and compiled C equivalence are outside this result.

## Hosted execution and retention

The [workflow](https://github.com/QRCS-CORP/QSC/blob/bab31967a4f1664a72f6d6c11e00a63ccc2e3b49/.github/workflows/assurance-qsa-lean-01-framing.yml) ran once on GitHub-hosted Ubuntu 24.04 x86-64. Lean 4.37.0 checked the [registered type](plan.json) with warnings treated as errors. The transitive axiom report listed only Classical.choice, Quot.sound, propext. The runner verified the compiler digest, all twelve package revisions and the retained field artifact. It used the Mathlib cache and built the selected imports.

The clean runner compiled eight unmodified QMAC-01 source dependencies and five framing modules. Only the framing export was checked. The [field job](https://github.com/QRCS-CORP/QSC/actions/runs/52841814861) and [shared qualification](https://github.com/QRCS-CORP/QSC/actions/runs/52838402273) were reused without redispatch.

The retained ZIP contains 39 files. Verification covered the measured commit, all 16 registered input hashes, the type and axiom report, all 38 internal hashes and the GitHub artifact digest. The original ZIP has SHA-256

`53cbccec7d804f809efe197c2d7896588a79d57e9e122cb95cf9201217c9ef5a`

To verify the retained evidence from a QSC checkout without executing Lean, run the following on Linux.

```bash
set -euo pipefail
cd Assurance/Components/QMAC/Design/Lean4
sha256sum -c SHA256SUMS
work=$(mktemp -d)
unzip -q Framing/Results/QSA-LEAN-01_QMAC-02_18279995634.zip -d "$work"
(cd "$work" && sha256sum -c SHA256SUMS)
```

The [live register](../claims.json) records the accepted proposition, dependencies, source identities and scope.
