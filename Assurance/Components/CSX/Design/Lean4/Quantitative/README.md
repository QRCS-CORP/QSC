# QSA-LEAN-09 · CSX quantitative authenticated encryption

[Statement register](plan.json) · [Type checks](Verify.lean) · [Fresh game](../Fresh/README.md) · [Retained game](../Online/README.md) · [Shared framework](../../../../../Common/Toolchain/Lean4/Quantitative/README.md)

**Checked on 1 January 2027 Eastern.** [Public QSC run 53189242328](https://github.com/QRCS-CORP/QSC/actions/runs/53189242328) · [Job 164710530194](https://github.com/QRCS-CORP/QSC/actions/runs/53189242328/job/164710530194) · [Measured revision](https://github.com/QRCS-CORP/QSC/commit/bfad5a57db9ade8207cc7a34ab39a168ce9be4ca) · [Evidence review](Results/evidence-review.json)

## Result

For either CSX-512 profile, the fresh-context proof covers authenticated encryption with live decryption of eligible submissions. For retained state, the two guarantees cover privacy with verification forced to reject and the probability of a first fresh acceptance across checkpoints. The retained proof makes no live-decryption composition claim.

Privacy measures the absolute difference between the probability of a correct hidden-bit guess and one half. The authentication bound applies for either value of the hidden bit. Write **G = v/2⁵¹²** for the full-tag guessing term at v verification attempts.

| Experiment | Upper bound |
|---|---|
| Privacy with verification forced to reject, either game | min(1/2, D + Sᵣ) |
| First fresh acceptance, fresh contexts | min(1, D + F + G) |
| Authenticated encryption with live decryption, fresh contexts | min(1/2, 2D + Sᵣ + F + G) |
| First fresh acceptance, retained checkpoints | min(1, D + O + G) |

The [assumption register](../../../../../Common/Toolchain/Lean4/Quantitative/assumptions.json) leaves each primitive estimate open. Apply each estimate to the actual profile, test class, public Keccak environment, key domain and budget.

- D bounds replacing the jointly derived 64-byte stream and MAC keys with independent uniform keys. Fresh authenticated encryption counts D twice because privacy and integrity each use a joint derivation test.
- Sᵣ bounds replacing the keyed stream after feed-forward for the specified number of rounds with one consistent random function on 128-bit counters. Its 128-byte output blocks may coincide at distinct inputs. The permutation-switching term is zero in this comparison. Sᵣ remains a separate assumption.
- F covers one-shot full tags for complete fresh records under one MAC key.
- O covers full tags for complete admitted checkpoint histories under a continuing key and squeezed state. It includes repeated histories, shared prefixes and earlier checkpoint boundaries. F alone cannot justify O.

## Profile correspondence

| Profile | Stream factor | Counter | Block | Key | Full tag |
|---|---|---:|---:|---:|---:|
| CSX-512/20 | S₂₀ | 16 bytes | 128 bytes | 64 bytes | 64 bytes |
| CSX-512/40 | S₄₀ | 16 bytes | 128 bytes | 64 bytes | 64 bytes |

The [projection](CsxProjection.lean) recovers the exact 14-byte name used in the cSHAKE request. An empty input selects the default name. A nonempty input takes its first 14 bytes and pads any shortfall with zeros. Distinct raw inputs may normalize to the same name. Both profiles use the same 72-byte rate, master key, effective name and empty customization. The resulting key slices start at offsets 0 and 72. Profile selection does not separate those slices across profiles. The assurance scope fixes one profile throughout each experiment.

The shared stream interface matches the serialized output after final word additions on the little-endian counter. The [accounting proof](CsxAccounting.lean) distinguishes the two profile factors and the two tag interfaces. The [fresh](CsxFreshQuant.lean) and [retained](CsxHistoryQuant.lean) theorems apply the actual finite games from [FreshBounds](../Fresh/FreshBounds.lean) and [OnlineBounds](../Online/OnlineBounds.lean). The shared framework supplies the price model, factors, totals, caps and thresholds.

## Resource conditions

The common simulator charge is **setup + T + σ × block price + (h + v) × record price + B × byte price**. T includes local work and interface steps. The allowance of 1 + σ + h + v calls covers the joint draw, block and tag tests. Setup, block and record prices already account for those calls, so the extra per-call charge is zero. Prices and coverage must apply to every strategy tape and both challenge bits, including all simulated companion keys.

Count σ by rounding up each encryption chunk separately to 128-byte blocks, including discarded tails. Both games require σ ≤ 2¹²⁸, disjoint consumed ranges, distinct encryption starts and a representable successor for each chunk. The stream estimate depends on this workload even though the switching contribution vanishes.

In fresh contexts, h counts issues and B counts framed bytes on issues and checks, including repetitions. In retained contexts h counts genuine checkpoint replies. B counts each complete authenticated prefix plus one unit per event on every visit. The projection connects these totals to the retained audit, including the first successful attempt. The simulator cost covers the rejection or first-acceptance path. It gives no measured execution time.

## Exact verification limit

For a target of 2⁻ᵏ, take a nonnegative integer z such that the applicable primitive contribution is at most z/2⁵¹². Use 2D + Sᵣ + F for fresh authenticated encryption, D + F for fresh authentication and D + O for retained authentication.

The [threshold proof](CsxThresholds.lean) shows that the uncapped allowance meets the target exactly when (z + v) × 2ᵏ ≤ 2⁵¹². Put N = floor(2⁵¹² / 2ᵏ). If z ≤ N, the largest certified verification budget is **N − z**. The next attempt exceeds this arithmetic allowance. If z > N, even zero attempts fail the criterion. These implications concern a sufficient upper bound and cannot establish the actual advantage at a larger budget. Reassess primitive coverage when changing any resource limit.

## Worked applications

The [applications](CsxApplications.lean) prove G ≤ 2⁻⁴⁸⁰ exactly when v ≤ 2³², with equality at 2³². Both profiles admit the following hypothetical examples at up to 2³² verification attempts and any admitted, covered block budget.

| Assumed maximum for each applicable primitive gap | Conditional target for each covered metric |
|---:|---:|
| 2⁻¹³¹ | 2⁻¹²⁸ |
| 2⁻¹⁹⁵ | 2⁻¹⁹² |
| 2⁻²⁵⁹ | 2⁻²⁵⁶ |

These are illustrative probability budgets. They establish neither numerical estimates for the primitives nor a security-strength rating.

## Scope

One uniform master key, fixed profile and effective name, one fair hidden bit and independent finite classical strategy coins. Use equal public shapes, valid buffers, exclusive ownership, nonempty payloads and full tags. Protect the schedule, exclude challenge decryption and issued transcripts, enforce authorized prefixes and external replay filtering, quarantine pending plaintext and discard on failure. The [CSX-05](../Fresh/README.md) and [CSX-06](../Online/README.md) records describe the exact admission rules and manually reviewed correspondence to the frozen source.

The results exclude retained live-decryption composition, post-forgery continuation, rollback, multi-user or cross-profile use, tag truncation, quantum access, side channels and compiled C equivalence. This is an internal formal assurance record.

## Acceptance and retention

| ID | Checked statement | Disposition |
|---|---|---|
| L09-01 | [projection](CsxProjection.lean) | checked exact |
| L09-02 | [thresholds](CsxThresholds.lean) | checked exact |
| L09-03 | [accounting](CsxAccounting.lean) | checked exact |
| L09-04 | [fresh](CsxFreshQuant.lean) | checked conditional |
| L09-05 | [retainedGuarantees](CsxHistoryQuant.lean) | checked conditional |
| L09-06 | [applications](CsxApplications.lean) | checked conditional |

The single public QSC job passed on its first attempt using Lean 4.37.0 on GitHub-hosted Ubuntu 24.04 x86-64. It rebuilt 39 unchanged modules as imports. No earlier verification target or qualification control ran. The runner checked each declaration against the registered type, with warnings treated as errors. All six axiom reports contained only propext, Classical.choice and Quot.sound.

The review matched the measured revision and job, all 48 registered proof and runner inputs, twelve retained input hashes, the compiler digest, the VCVio revision, the twelve locked dependencies and the shared assumption register. The [original archive](Results/QSA-LEAN-09_18421273992.zip) contains 104 files. Its SHA-256 matched the Actions upload and all 103 internal checksums verified. [Retention checksums](Results/SHA256SUMS) cover the evidence and the review.
