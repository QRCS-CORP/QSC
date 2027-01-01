# QSA-LEAN-06 · QMAC quantitative authentication

[Statement register](plan.json) · [Type checks](Verify.lean) · [QMAC-05](../Authentication/README.md) · [Shared framework](../../../../../Common/Toolchain/Lean4/Quantitative/README.md)

**Checked on 31 December 2026 Eastern.** [Public QSC run 53073813003](https://github.com/QRCS-CORP/QSC/actions/runs/53073813003) · [Job 164347273430](https://github.com/QRCS-CORP/QSC/actions/runs/53073813003/job/164347273430) · [Measured revision](https://github.com/QRCS-CORP/QSC/commit/9398a15472af2331f2ccf2155485f6d9f94a2da5) · [Evidence review](Results/evidence-review.json)

## Claim

For a single uniform 32-byte master key, let q bound tag issuances and v bound full-tag verifications, including repeats. Let n be an inclusive message limit below 2⁶⁴ bytes. Put d = floor(n / 32) + 2. With the coverage and joint byte-row premises below, the probability of a first fresh acceptance is at most

**min(1, ε + v d / 2²⁵⁶).**

The comparison with a uniform function pays at most min(1, v d / 2²⁵⁶). The extra ε covers the entire joint derivation service. At zero checks the actual success probability is exactly zero for any derivation, without a pseudorandomness premise.

| ID | Checked statement | Result scope |
|---|---|---|
| L06-01 | [Row correspondence](QmacRows.lean) | Byte and block bijection, preservation of nonce and customization identity, H and F slices at 0 and 32, keyed table equality and uniform table probability. |
| L06-02 | [Reduction transfer](QmacTransfer.lean) | Adaptive response and cost preservation, equality of the two distinguishing gaps, and a lossless implication from the byte-row premise to the earlier joint premise. |
| L06-03 | [Budget and check limit](QmacLimits.lean) | Inclusive message cap, symbolic simulation price, zero-check case and exact integer criterion for a dyadic bound. |
| L06-04 | [Authentication guarantee](QmacGuarantee.lean) | First fresh acceptance in the original finite game under the declared byte-row and eligibility premises, specialized to the shared forgery metric. |
| L06-05 | [Application](QmacExamples.lean) | Framing endpoints, an admitted replay followed by a different message, an ideal probability ceiling and a conditional keyed example. |

## Experiment and assumptions

The key, strategy tape and ideal random function use the finite uniform distributions from QMAC-05. The same tape governs every response in an interaction. Each classical query selects a label in a finite injective set of nonce and customization pairs. Repeating a label returns the same two words. For one new tag per nonce across all customizations, issuance discloses all 32 tag bytes. Reusing a tagging nonce aborts. An exact replay can select a continuation and cannot count as a fresh success. A different full match ends the experiment. The empty message belongs to streaming finalization.

The [shared joint interface](../../../../../Common/Toolchain/Lean4/Quantitative/SharedPrimitives.lean) uses one row for both words. The key is the cSHAKE256 input, the 32-byte nonce supplies the function name and the information string supplies the customization. The [initialization mapping](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c#L325-L363) reads H then F. [Finalization](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/qmac.c#L234-L257) includes a padding block and a length block. The correspondence to C is manually reviewed. The proof assumes callers enforce the key and nonce widths, nonce uniqueness, representable inputs and full-tag comparison.

**Open primitive premise.** RowPRF bounds the absolute difference in test acceptance between a keyed row and one stable uniform function returning a pair of 32-byte words per input. The same public environment applies to every keyed call. The reduction carries the independent tape through both sample-space bijections. The proof does not assign a numerical bound to concrete cSHAKE256.

**Resource coverage.** For each tape the translated simulator uses at most q + v calls and (q + v)d framed block steps. The eligible class must cover the actual compiled test. At prices r the charge is setup + t + (q + v) × call price + (q + v)d × block price + (q + v) × record price + b × byte price. Local work t and encoded bytes b are caller-supplied budgets. They must include the relevant strategy, serialization, table and comparison costs. No CPU-cycle measurement is implied.

The proof uses the shared joint interface, budget, forgery total, cap and threshold rule directly. It keeps the randomized test in the QMAC experiment. The earlier component exports and qualification controls are excluded from the verification targets.

## Applying a probability target

Suppose external evidence covers ε ≤ w / 2²⁵⁶ for a nonnegative integer w at the chosen resource limits. A target of 2⁻ᵏ follows if (w + v d) 2ᵏ ≤ 2²⁵⁶. With d positive and w 2ᵏ ≤ 2²⁵⁶, the equivalent maximum verification count for this arithmetic criterion is

**floor((2²⁵⁶ − w 2ᵏ) / (d 2ᵏ)).**

The initial fit condition prevents truncated subtraction from turning an infeasible allowance into an apparent zero-check budget. This maximum applies to the stated bound at fixed w. Changing the query budget requires checking whether the premise still applies.

For the illustrative ceiling of **1 MiB per message** and **2³² checks**, d = 32,770. The ideal contribution is at most 32,770 / 2²²⁴, strictly below 2⁻²⁰⁸. If the eligible joint gap is at most 2⁻¹²⁹, the keyed probability is at most 2⁻¹²⁸. These values illustrate the theorem. They establish no deployed strength rating or default operational limits.

The result excludes nonce misuse, tag truncation, multiple keys, quantum queries, side channels and compiled implementation equivalence. It carries no external certification.

## Acceptance and retention

L06-01 through L06-03 are checked exact. L06-04 and L06-05 are checked conditional. The independent full-type file checks exactly those five declarations. The single public GitHub job finished on its first attempt using Lean 4.37.0 on Ubuntu 24.04 x86-64. The pinned Mathlib cache was used. The job matched all twelve dependency revisions and rebuilt 31 unchanged imported modules. It ran zero earlier export checks and zero qualification controls.

The internal review verified all 39 source and runner inputs, ten retained input pins, the job log, all five theorem types and each axiom report. The only logical dependencies were propext, Classical.choice and Quot.sound. The [original archive](Results/QSA-LEAN-06_18375135757.zip) contains 86 files. Its SHA-256 digest matched the Actions upload record, and all 85 member digests verified. The [retention checksums](Results/SHA256SUMS) cover the archive and the review.
