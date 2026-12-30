# QMAC-04 · Differential probability bound

**Checked exact · 2026-12-30 · QRCS-LEAN-1.0**

Fix two distinct byte strings m and m′, each shorter than 2⁶⁴ bytes, and a field element Δ. Choose any d that covers both framed lengths. For a field input H sampled uniformly from all 2²⁵⁶ elements, including zero, Lean proved

**Pr[Pₘ(H) + Pₘ′(H) = Δ] ≤ min(1, d / 2²⁵⁶).**

The count of inputs satisfying the equality is at most min(2²⁵⁶, d). The probability is that count divided by 2²⁵⁶, computed in the rationals. A fixed offset of zero includes the collision case.

[Theorem](DifferenceModel.lean) · [Type check](Verify.lean) · [Measured commit](https://github.com/QRCS-CORP/QSC/commit/75e2d95fcca2e20b6b721bc88c367322d46d6314) · [Run 52856627988](https://github.com/QRCS-CORP/QSC/actions/runs/52856627988) · [Job 163627436678](https://github.com/QRCS-CORP/QSC/actions/runs/52856627988/job/163627436678) · [Evidence review](Results/evidence-review.json) · [Retained archive](Results/QSA-LEAN-01_QMAC-04_18283329931.zip)

## How to choose d

A message of n bytes has floor(n / 32) + 2 blocks after framing. The two final blocks contain the padded suffix and the original byte count. Use the larger of the two frame sizes, or a common upper limit.

| Fixed inputs | Frame sizes | Bound |
|---|---|---|
| Empty stream and one byte | 2 and 2 | 2 / 2²⁵⁶ |
| Empty stream and 32 zero bytes | 2 and 3 | 3 / 2²⁵⁶ |
| Two distinct messages of 2⁶⁴ − 1 bytes each | 2⁵⁹ + 1 each | (2⁵⁹ + 1) / 2²⁵⁶ |

The empty stream uses initialization followed by finalization. A full 32-byte block leaves an empty suffix and still needs a padding block. The theorem covers leading zero blocks even when they lower the polynomial degree. These are direct applications of one theorem.

## Proof and correspondence

1. [DifferencePoly](DifferencePoly.lean) forms Pₘ + Pₘ′ − C(Δ). Only the constant coefficient changes with Δ. If the polynomial were zero, every positive-power coefficient of the two messages would agree in characteristic two. Their constant coefficients are both zero. [QMAC-02 injectivity](../Framing/Framing.lean) would then identify the messages. The frame bounds force every coefficient above d to vanish.
2. [UniformRoots](UniformRoots.lean) uses [QMAC-01 irreducibility and field order](../Field/FieldProof.lean). Each solution is a distinct root, so their count is bounded by the degree and by the field size. Dividing by the full field size gives the stated bound.
3. [Difference](Difference.lean) uses [QMAC-03 evaluation](../Streaming/StreamFinal.lean) for two arbitrary ordered chunk lists whose concatenated byte strings differ. For each H, the common final mask F cancels in the XOR of the two model outputs. The 32-byte encoding bijection preserves the sample space and the number of matching inputs, so the bound also holds for uniformly sampled 32-byte H.

The [block update](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c#L210-L217) implements the recurrence, and [finalization](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c#L234-L257) absorbs the two final blocks before applying the mask. This mapping is a source review. The checked statement concerns the mathematical design, as described in the [QMAC formal paper](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/qmac_formal.pdf).

The common-mask identity compares two mathematical evaluations. The caller still supplies a distinct nonce for each new tag under a key. Uniform H is the distribution in this theorem. The [joint derivation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c#L349-L356) and the adaptive authentication experiment belong to QMAC-05.

## Verification and retention

A second internal Codex reviewer checked the proposition, domain and proof against the [frozen objective](../../../../../Common/Toolchain/Lean4/objectives.json) on 2026-12-30. The [claim record](../claims.json) identifies the review scope, source hashes and dependencies.

The [workflow](https://github.com/QRCS-CORP/QSC/blob/75e2d95fcca2e20b6b721bc88c367322d46d6314/.github/workflows/assurance-qsa-lean-01-difference.yml) ran on GitHub-hosted Ubuntu 24.04 x86-64 in one job on attempt 1. It verified the Lean compiler digest, twelve package revisions and three prerequisite archives. It used the pinned Mathlib cache, rebuilt the fifteen unchanged library modules and compiled five new modules with warnings treated as errors. It checked only QRCS.QMAC.differenceBound. The prior export checks and all seven shared controls were excluded.

Lean reported only Classical.choice, Quot.sound, propext. The archive review matched the full theorem type, all 23 [registered inputs](plan.json), all 53 archive members and 52 internal checksums. The downloaded artifact matched GitHub's SHA-256 digest.

`02d67eafe3640215fa5d1545b622d8ce753be8157a1b8d79826930ad7874d306`

From a Linux checkout, verify the component and original archive without executing the proof.

```bash
set -euo pipefail
cd Assurance/Components/QMAC/Design/Lean4
sha256sum -c SHA256SUMS
work=$(mktemp -d)
unzip -q Difference/Results/QSA-LEAN-01_QMAC-04_18283329931.zip -d "$work"
(cd "$work" && sha256sum -c SHA256SUMS)
```
