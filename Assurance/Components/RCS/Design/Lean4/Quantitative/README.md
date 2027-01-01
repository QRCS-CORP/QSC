# QSA-LEAN-08 · RCS quantitative authenticated encryption

[Statement register](plan.json) · [Type checks](Verify.lean) · [Fresh game](../Fresh/README.md) · [Retained game](../Online/README.md) · [Shared framework](../../../../../Common/Toolchain/Lean4/Quantitative/README.md)

**Checked on 1 January 2027 Eastern.** [Public QSC run 53187818511](https://github.com/QRCS-CORP/QSC/actions/runs/53187818511) · [Job 164706019099](https://github.com/QRCS-CORP/QSC/actions/runs/53187818511/job/164706019099) · [Measured revision](https://github.com/QRCS-CORP/QSC/commit/40a1e8d10c4b9d3907dca079dce59e3325ee14e5) · [Evidence review](Results/evidence-review.json)

## Result

For each profile, the fresh-context game bounds privacy under live decryption of eligible submissions. The retained-state game gives two separate guarantees, privacy with verification forced to reject and the probability of first fresh acceptance across checkpoints. It makes no claim about live decryption after a retained-state forgery.

The privacy advantage is the absolute difference between the probability of a correct bit guess and one half. Integrity counts the probability of at least one fresh acceptance for either choice of the hidden bit.

| Experiment | Upper bound |
|---|---|
| Privacy with verification forced to reject, either game | min(1/2, D + P + S) |
| First fresh acceptance in fresh contexts | min(1, D + F + G) |
| Authenticated encryption with live decryption in fresh contexts | min(1/2, 2D + P + F + S + G) |
| First fresh acceptance across retained checkpoints | min(1, D + O + G) |

With σ consumed encryption blocks, v verification attempts and a t-bit full tag, **S = σ(σ−1)/2²⁵⁷** and **G = v/2ᵗ**. Both terms are exact expressions for contributions to an upper bound. S vanishes for zero or one block. G vanishes for zero attempts.

The [assumption register](../../../../../Common/Toolchain/Lean4/Quantitative/assumptions.json) leaves the following gaps open. Their values must be justified for the particular profile, common permutation environment, test class and workload.

- D bounds joint replacement of all round keys and the MAC key by independent uniform material. The privacy and integrity reductions use separate tests. Their sum charges D twice before the half cap.
- P bounds the change from the keyed block permutation to uniform sampling without replacement on distinct counters. S accounts for the subsequent change to independent blocks.
- F covers a one-shot keyed full-tag function under one MAC key over fresh encoded records.
- O covers the stateful tag function over full checkpoint histories under one key, with shared prefixes, prior squeezes and repeat queries. The proof requires O separately. A one-shot estimate for F cannot discharge it.

## Profile and resource correspondence

| Profile | Rounds | Schedule bytes | MAC offset | Key and full tag bits |
|---|---:|---:|---:|---:|
| RCS-256 | 14 | 480 | 544 | 256 |
| RCS-256 extended | 22 | 736 | 816 | 256 |
| RCS-512 | 21 | 704 | 720 | 512 |
| RCS-512 extended | 30 | 992 | 1,008 | 512 |

The [profile proof](RcsProjection.lean) maps the shared derivation row to the original keyed family with its authenticated name, rate, master bytes and fixed customization. The schedule and MAC slices match the RCS joint draw byte for byte. The [accounting proof](RcsAccounting.lean) projects factor estimates onto each game's original test types. The [fresh](RcsFreshQuant.lean) and [retained](RcsHistoryQuant.lean) proofs apply the finite probability theorems in [FreshBounds](../Fresh/FreshBounds.lean) and [OnlineBounds](../Online/OnlineBounds.lean) directly. The shared layer supplies factors, limits, prices, totals, caps and thresholds. No abstract probability evaluator stands in for the RCS games.

The common cost is **setup + T + σ × block price + (h + v) × record price + L × byte price**. T includes local work and interface steps. The call allowance 1 + σ + h + v covers the joint, block and tag interfaces. Their setup, block and record charges already price the calls, so the additional per-call coefficient is zero. Prices require external calibration. Tests for both challenge bits, every tape and all relevant companion keys or schedules must be eligible at those prices.

Count σ by rounding up each encryption chunk separately to 32-byte blocks. Fresh h counts encryption issues, and L covers every encoded record visited. Retained h counts disclosed checkpoint tags. Retained L counts full authenticated prefixes plus a unit per event on every visit, including empty calls and repeated prefixes. The checks budget includes submitted attempts along the corresponding rejection path.

## Verification limits

For a desired upper bound 2⁻ᵏ, fix an integer z such that the primitive contribution is at most z/2ᵗ at the stated cost. Use 2D + P + F for fresh authenticated encryption. For authentication alone use D + F or D + O and set the switching input n to zero. For fresh authenticated encryption set n = σ.

Define B = z × 2²⁵⁷ + 2ᵗ × n(n−1) and N = 2ᵗ × 2²⁵⁷. The [integer criterion](RcsThresholds.lean) for the uncapped allowance is (B + v × 2²⁵⁷) × 2ᵏ ≤ N. Lean proves it is equivalent to both of the following conditions.

1. B × 2ᵏ ≤ N.
2. v ≤ floor((N − B × 2ᵏ) / (2²⁵⁷ × 2ᵏ)).

The first condition rules out an infeasible zero-attempt budget when natural subtraction truncates at zero. This gives a sufficient certificate for the actual advantage. A change to the budget requires checking that the primitive bounds and resource coverage still apply. Privacy alone uses the uncapped privacy total multiplied by 2ᵏ.

## Worked applications

The [applications](RcsApplications.lean) cover all four profiles at up to 2³² consumed encryption blocks and 2³² verification attempts. The switching term is below 2⁻¹⁹³. Guessing contributes at most 2⁻²²⁴ for 256-bit tags and 2⁻⁴⁸⁰ for 512-bit tags. Their sum is below 2⁻¹⁹². These are residual terms only.

| Hypothetical limit on each applicable gap | Resulting upper bound for each covered metric |
|---:|---:|
| 2⁻¹³² | 2⁻¹²⁸ |
| 2⁻¹⁹⁶ | 2⁻¹⁹² |

Both examples apply to each profile when all game conditions hold. Neither example estimates the primitives, assigns a security rating or sets operational defaults.

## Scope

One independent uniform master key, a fixed profile and customization, one fair challenge bit and independent finite classical strategy coins. Match public shapes and protect the schedule, including boundaries and checkpoint flags. Enforce unique encryption starts, disjoint consumed counters, valid buffers, exclusive ownership, full tags, external replay filtering, plaintext quarantine and discard on failure. Retained checks require authorized prefixes. See the [RCS-05](../Fresh/README.md) and [RCS-06](../Online/README.md) admission rules and manually reviewed source correspondence at the frozen revision.

The results exclude retained live-decryption composition, post-forgery continuation, rollback, cross-profile or multi-user security, quantum access, side channels, tag truncation and compiled C equivalence. This is an internal formal assurance record.

## Acceptance and retention

| ID | Checked statement | Disposition |
|---|---|---|
| L08-01 | [projection](RcsProjection.lean) | checked exact |
| L08-02 | [thresholds](RcsThresholds.lean) | checked exact |
| L08-03 | [accounting](RcsAccounting.lean) | checked exact |
| L08-04 | [fresh](RcsFreshQuant.lean) | checked conditional |
| L08-05 | [retained](RcsHistoryQuant.lean) | checked conditional |
| L08-06 | [applications](RcsApplications.lean) | checked conditional |

The single public QSC job passed on its first attempt using Lean 4.37.0 on GitHub-hosted Ubuntu 24.04 x86-64. It rebuilt 55 unchanged modules as imports. No earlier verification target or qualification control ran. The runner checked each new declaration against the registered type, with warnings treated as errors. All six axiom reports contained only `propext`, `Classical.choice` and `Quot.sound`.

The review matched the measured revision and job, all 64 registered proof and runner inputs, twelve retained input hashes, the compiler digest, the VCVio revision, the twelve locked dependencies and the shared assumption register. The [original archive](Results/QSA-LEAN-08_18420647011.zip) contains 136 files. Its SHA-256 matched the Actions upload and all 135 internal checksums verified. [Retention checksums](Results/SHA256SUMS) cover the archive and the review.
