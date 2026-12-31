# QMAC-05 · Conditional authentication security

**Checked conditional · 2026-12-30 Eastern · QRCS-LEAN-1.0**

For one uniformly sampled 256-bit master key, at most q tagging queries and v adaptive full-tag checks, Lean proved

**Pr[first fresh acceptance] ≤ min(1, ε + v d / 2²⁵⁶).**

For one verification the bound is **min(1, ε + d / 2²⁵⁶)**. Here d bounds the number of framed blocks in each message. The term ε bounds the distinguishing advantage of the **joint** derivation of H and F for the specified resource class.

[Theorem](AuthenticationModel.lean) · [Type check](Verify.lean) · [Measured revision](https://github.com/QRCS-CORP/QSC/commit/69dc164202b3ce054f7708977c0a5f94cf6b2172) · [Run 52880722308](https://github.com/QRCS-CORP/QSC/actions/runs/52880722308) · [Job 163708492309](https://github.com/QRCS-CORP/QSC/actions/runs/52880722308/job/163708492309) · [Evidence review](Results/evidence-review.json) · [Retained ZIP](Results/QSA-LEAN-01_QMAC-05_18295245684.zip)

## Experiment

The [response tree](AuthGame.lean) represents a classical strategy. A uniform random tape fixes its choices for the entire interaction. The tape is independent of the master key or ideal table. Each response selects a continuation, allowing interleaved tagging and verification. The finite set of public input labels maps injectively to nonce and customization pairs. It can contain every input reachable by a bounded strategy across all tapes and replies.

- **Tagging.** The caller uses a distinct 32-byte nonce for each new tag under the key, including across changes of customization. A repeated tagging nonce aborts without success. An accepted tagging request discloses the complete 32-byte tag and records the message and tag under its input.
- **Verification.** An exact replay of the same input, message and tag returns true and continues without winning. Any other matching full tag ends the experiment with success. A failed check returns false. Repeated checks see the same pair at the same input.
- **Message domain.** Each byte length n is below 2⁶⁴ and floor(n / 32) + 2 ≤ d. The two final blocks include the padding marker and original length. The [streaming result](../Streaming/README.md) lets the proof use one canonical mathematical chunk. The empty message corresponds to initialization followed by finalization without an update.

## Ideal probability

The ideal oracle samples a uniform function from the public input set to pairs of 32-byte blocks. The proof counts tables consistent with the disclosed tags at each branch. With N = 2²⁵⁶, the [single-input proof](AuthPoint.lean) gives these contributions to the comparison experiment.

| Candidate | Reason | Bound |
|---|---|---:|
| Input with no disclosed tag | For each H, exactly one mask gives the proposed tag. | 1/N |
| Same input and bytes, changed tag | The disclosed tag fixes the only possible output. | 0 |
| Same input, different bytes | Each H fixes a unique mask consistent with the disclosure. [QMAC-04](../Difference/README.md) bounds the number of H values matching the fixed offset. | min(1, d/N) |
| Exact replay | The known answer selects the true continuation. | 0 fresh successes |

[Coordinate exchange](AuthExchange.lean) and [history consistency](AuthBranch.lean) lift these cases to complete tables, including branches with zero mass. At issuance, the tag answers partition the tables into disjoint branches. At each fresh check, the [adaptive induction](AuthIdeal.lean) bounds success by the union of the immediate match and the continuation on a forced rejection. Both terms use the same tables. This avoids an independence assumption about earlier verification outcomes. [Finite counts](AuthCount.lean) and [normalization over tapes](AuthMass.lean) give **min(1, v d/N)** in the ideal experiment.

## Derivation assumption and reduction

In the [QSC initialization path](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c#L325-L363), cSHAKE256 takes the key, nonce as name and information bytes as customization. The first 32 bytes encode H and the next 32 encode F. The theorem represents this joint operation by the parameter D. The [source mapping for finalization](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c#L234-L257) connects it to the full masked output. Caller-enforced nonce uniqueness and a verifier that compares every tag byte are operational requirements.

The [simulator](AuthOracle.lean) converts the response tree to a Boolean oracle test. Lean proves pointwise that its answer equals first fresh acceptance for every oracle. Consequently the test's distinguishing advantage is exactly the absolute difference between real and ideal success probabilities. The simulator uses at most **q + v** joint calls and **(q + v)d** framed block steps.

The [JointPRF premise](AuthReduction.lean) bounds the absolute difference in output probabilities between a keyed oracle and a uniform function for every permitted test within those budgets. A separate hypothesis places this simulator in that class, including strategy execution, encoding, table management and comparisons. The proof adds ε once. Assigning a numerical ε to the QSC derivation requires a justification for that class. The profile excludes truncated tags, multiple keys and quantum oracle access.

## Applying the bound

With q = 1, v = 2 and d = 3, an empty message and a 32-byte message both fit. A strategy can obtain a tag, replay it, then choose a second check based on the reply. The replay consumes a check and contributes no fresh success. The uniform two-check bound adds at most 6/2²⁵⁶ to ε. At v = 0 the ideal bound is zero. These examples illustrate the universal result.

## Review and retention

A second internal Codex reviewer checked the definitions and theorem against the [frozen objective](../../../../../Common/Toolchain/Lean4/objectives.json). The [claim record](../claims.json) preserves the premises and source correspondence. This is a design proof with manual C mapping.

The [workflow](https://github.com/QRCS-CORP/QSC/blob/69dc164202b3ce054f7708977c0a5f94cf6b2172/.github/workflows/assurance-qsa-lean-01-authentication.yml) completed in one GitHub-hosted Ubuntu 24.04 x86-64 job on attempt 1. It checked the compiler digest, all twelve package revisions and four earlier archives. It used the pinned Mathlib cache, rebuilt 18 unchanged prerequisite modules and compiled 11 new modules with warnings treated as errors. Only QRCS.QMAC.forgeryBound was checked as a registered export. No previous export or qualification control ran.

Lean reported only Classical.choice, Quot.sound, propext. Review matched all 32 [registered inputs](plan.json), 71 archive members, 70 internal hashes and the GitHub artifact digest.

**Original archive SHA-256**

`40295d5fa69154b2d899ca6aaf907c99cf859649fa641dec1295e73e15c3de11`

Verify both manifests from a Linux checkout without running Lean.

```bash
set -euo pipefail
cd Assurance/Components/QMAC/Design/Lean4
sha256sum -c SHA256SUMS
work=$(mktemp -d)
unzip -q Authentication/Results/QSA-LEAN-01_QMAC-05_18295245684.zip -d "$work"
(cd "$work" && sha256sum -c SHA256SUMS)
```
