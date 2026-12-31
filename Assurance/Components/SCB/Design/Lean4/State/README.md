# SCB-01 · State encoding

**Checked exact · 2026-12-30 Eastern · QSA-LEAN-02 · QRCS-LEAN-1.0**

Lean proved the initial cache key and the result of each valid update for both SCB profiles. The result covers 32-bit and 64-bit size_t. The same fixed Keccak state operation, invoked with 24 rounds, is used throughout.

[Theorem](StateEncoding.lean) · [Registered type](Verify.lean) · [Measured revision](https://github.com/QRCS-CORP/QSC/commit/be8364003cc0b7bc5f49edaaba99142e23f19434) · [Public run 52881981250](https://github.com/QRCS-CORP/QSC/actions/runs/52881981250) · [Job 163712674485](https://github.com/QRCS-CORP/QSC/actions/runs/52881981250/job/163712674485) · [Evidence review](Results/evidence-review.json) · [Retained ZIP](Results/QSA-LEAN-02_SCB-01_18295298494.zip)

| Profile | Seed bytes | Rate bytes | Active key bytes | Inactive bytes after initialization | Update |
|---|---:|---:|---:|---:|---|
| SCB-256 | 32 | 136 | 32 | 32 zero bytes | SHA3-256 |
| SCB-512 | 64 | 72 | 64 | 0 | SHA3-512 |

## Checked encoding

[Initialization](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c#L144-L192) selects the profile from the seed length. The [name](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c#L8-L11) is exactly eight bytes, `53 43 42 20 76 31 2e 64` (SCB v1.d). No terminator is absorbed. The name selects the cSHAKE domain even for empty personalization. SCB-512 uses QSC's extended XOF parameters.

1. [LeftEncode](LeftEncode.lean) proves that the leading octet counts the following big-endian digits. The digits recover the value and have minimal positive width for every value below 2⁶⁴. Zero encodes as `01 00`.
2. [Transcript](Transcript.lean) equates the [five customization updates](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L1182-L1222) to the concatenation of left_encode(rate in bytes), `01 40`, the eight name bytes, left_encode(personalization length in bits), and the personalization bytes. [SpongePad](SpongePad.lean) proves zero alignment to the first rate multiple, without an extra block when already aligned.
3. The seed follows that aligned prefix. [Named calls](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4588-L4606) use domain `04`. The empty-name, empty-customization branch uses SHAKE domain `1f`. [SpongeCore](SpongeCore.lean) absorbs the bytes in order, including the final high bit. The model includes the permutation performed by the [first C squeeze](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4102-L4137). The first rate block supplies exactly the active cache prefix.
4. [Update](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c#L270-L291) takes a positive, representable number of seed bytes. Lean equates the two absorption calls to the **old active key followed by the new seed bytes**. [SHA3 finalization](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4306-L4345) uses domain `06` and writes (200 − rate)/2 bytes. This is exactly the original key width. The inactive cache suffix, rate, active width and both public costs are preserved.

[Profile](Profile.lean) and [StateOps](StateOps.lean) model the [public parameters and context](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.h#L92-L152) and [Keccak constants](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.h#L128-L197). The public CPU range is 1 through 1000 and the memory range is 1 through 128 MiB. The customization byte count must not exceed floor(SIZE_MAX/8). The model uses a present, exclusively owned context and readable storage. It permits a null personalization buffer at length zero. Guarded rejection describes the path when execution proceeds past any assertions.

## Boundary cases

The following inputs illustrate the universal theorem. They require no additional executions.

| Input or boundary | Consequence |
|---|---|
| 32 or 64 zero seed bytes, empty personalization, costs 1 and 1 | Initialization succeeds. The customization length is encoded as `01 00` and the named domain remains `04`. |
| 121 personalization bytes at rate 136, or 57 at rate 72, with costs 1000 and 128 | Each prefix occupies exactly one rate block. Its length field takes three bytes. |
| 103 update bytes at rate 136, or 7 at rate 72 | The active key and seed leave one byte. The final byte is `86`. |
| 104 update bytes at rate 136, or 8 at rate 72 | The message fills one block. SHA3 adds a complete padding block. |
| Invalid initialization width, excessive customization count or out-of-range costs | The guarded path clears the cache and resets both costs, length and rate. |
| Zero-length update on a live context | The guarded path preserves the prior state. |

The [formal paper](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/scb_formal.pdf), algorithms 1 and 3, identifies the named derivation and the ordered update. The [specification](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/scb_specification.pdf) uses broader SHAKE terminology. The frozen source and [independent reference](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/SCB/References/reference.py) fix the exact primitive choices used here.

## Review and retention

A second internal Codex reviewer checked the statement, scope and source correspondence against [SCB-01](../../../../../Common/Toolchain/Lean4/objectives.json). The theorem holds for every fixed Keccak operation. It addresses input encoding and state transitions. Keccak round correctness, compiled C equivalence and the later generation and output objectives are outside this result.

The [workflow](https://github.com/QRCS-CORP/QSC/blob/be8364003cc0b7bc5f49edaaba99142e23f19434/.github/workflows/assurance-qsa-lean-02-state.yml) completed on attempt 1 in one public GitHub-hosted Ubuntu 24.04 x86-64 job. It verified the Lean 4.37.0 compiler digest, the qualified workspace revision, twelve manifest pins and the retained qualification record. All nine modules use the bundled standard library. Only QRCS.SCB.stateEncoding was checked. No earlier controls, construction checks or native tests ran.

The [review](Results/evidence-review.json) verifies all 11 [registered inputs](plan.json), the full proposition, the logical dependencies Classical.choice, Quot.sound, propext, all 30 ZIP members and 29 internal checksums. The [claim record](../claims.json) binds the model and four source file hashes to this result.

**Original archive SHA-256**

`141b108e67959977f0c5cd1900fcba4568e3ceb186cdb2d51a503b15e718abbd`

Verify the retained component and archive from a Linux checkout without running Lean.

```bash
set -euo pipefail
cd Assurance/Components/SCB/Design/Lean4
sha256sum -c SHA256SUMS
work=$(mktemp -d)
unzip -q State/Results/QSA-LEAN-02_SCB-01_18295298494.zip -d "$work"
(cd "$work" && sha256sum -c SHA256SUMS)
```
