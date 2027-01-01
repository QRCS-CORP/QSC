# QSA-LEAN-05 · Shared quantitative assurance

**Checked on 31 December 2026 Eastern** · [Public QSC run 53069440475](https://github.com/QRCS-CORP/QSC/actions/runs/53069440475) · [Job 164333264784](https://github.com/QRCS-CORP/QSC/actions/runs/53069440475/job/164333264784) · [Measured revision](https://github.com/QRCS-CORP/QSC/commit/b0822b61ae7bff87d90e45695cc9bd8c5c955854) · [Evidence review](Results/evidence-review.json)

All four registered statements passed in a single Ubuntu 24.04 job at the measured revision. Three exact statements cover interfaces, resource accounting and model witnesses. The quantitative transfer theorem is conditional. The runner used Lean 4.37.0 and the pinned Mathlib dependencies. It matched the [prior qualification](../Results/qualification-review.json) and all six retained conditional archives without rerunning their checks.

This extension to [QRCS-LEAN-1.0](../QRCS_Lean_4_Cryptographic_Assurance_Standard_v1.0.md) gives the four constructions common interfaces and rules for combining bounds. It preserves the [original 22-objective register](../objectives.json). The new objectives have their own [statement freeze](plan.json), [assumption register](assumptions.json) and [independent type checks](Verify.lean).

## What the four statements establish

| ID | Declaration | Scope |
|---|---|---|
| L05-01 | [primitiveSpec](SharedPrimitives.lean) | Repeated XOF reads agree on their common prefix. Paired key slices use the same row at disjoint positions. Checkpoint concatenation resumes from the state returned by the previous squeeze. |
| L05-02 | [registered](AssumptionRegister.lean) | Fresh and online tag requirements are distinct. Fresh AE counts joint derivation twice. A larger budget never decreases the charged work. A repeated prefix visit adds its full byte charge. |
| L05-03 | [quantitative](QuantitativeBounds.lean) | A sequence of covered comparisons pays the sum of its gaps. Separate rules cover both SCB games, fresh AE composition and conversion of a rational inequality to a probability threshold. |
| L05-04 | [witnesses](ScopeWitnesses.lean) | A point-mass example exhibits a covered comparison at the budget limit. Additional cases check zero verification attempts, SCB with one query and one pass, tag and seed dimensions and an illustrative rational threshold. |

## Applying the framework

Fix one profile, one uniformly random secret and one classical experiment. Bind the actual sampling rules, encoded addresses, domain, strategy and oracle interactions to the same public environment. The interfaces describe lengths and consistency. Their types alone imply no statistical independence or pseudorandomness. In particular, supplying a block permutation includes inverse laws but gives no estimate for distinguishing that permutation.

The register binds six earlier declarations, their statement digests, profiles, quantitative formulas, source evidence and conditions of use. The runner checks the retained claims, plans, reviews and archives by identity. It does not import earlier proof files. Linking a concrete probability space to a new instance of the abstract comparison rules is an additional application obligation. The register records which obligations remain open.

| Claim | Index | Charged terms and convention |
|---|---|---|
| QMAC-05 | forgery | Joint cSHAKE256 pair gap plus v d / 2²⁵⁶. The degree cap includes padding and the length block. One nonce per issuance. |
| SCB-05 | seedIdeal | With k = passes + 2, the numerator is k q + k(k−1)/2. Divide by 2 raised to the seed width in bits. The ideal experiment uses one fresh output and one consistent SHAKE table. |
| SCB extension | seedConcrete | Add separate bounds for changing the seeded and independent-output comparisons. Both remain open. |
| RCS-05, RCS-06 | privacy | Joint derivation and profile-specific permutation gaps plus σ(σ−1)/2²⁵⁷. Count every consumed block including discarded tails. |
| CSX-05, CSX-06 | privacy | Joint derivation and profile-specific post-feed-forward function gaps. |
| RCS and CSX | auth | Joint derivation plus either the fresh full-tag gap or the full-history checkpoint gap, then v / 2ᵗ for t tag bits. Retain the squeezed state after success. |
| RCS-05, CSX-05 | ae | Sum the uncapped privacy and fresh authentication terms before taking the half cap. The live-decryption composition inequality must be supplied. |

Privacy and fresh AE use excess guessing probability above one half. They have a cap of one half. All other reported probabilities and absolute differences have a cap of one. Retained-state privacy rejects checks and integrity ends on the first fresh acceptance. There is no retained-state live-decryption AE rule.

### Conditions for a numerical application

1. Supply the construction-specific admissibility and freshness conditions from the register, including the schedule, counter ranges, external replay control and plaintext quarantine wherever required.
2. Assign finite budgets counting repeated queries, attempts, events and complete encoded prefixes. Charge setup, local work, calls, blocks, records and bytes at the chosen nonnegative prices. For the existing record formulas, count interface steps in local work and set the additional call price to zero. The QMAC cost projection supplies query and block counts only. Include the remaining simulation overhead before proving coverage.
3. Bind each comparison to its actual tests, acceptance probabilities and prescribed cost. Prove eligibility for the full class used by the reduction. A path requires matching endpoints. The SCB rule instead compares both changes explicitly. Use the appropriate ideal residual and range bound.
4. For a target k, prove that the uncapped total multiplied by 2ᵏ is at most one. This sufficient condition certifies an advantage at most 2⁻ᵏ under the declared premises and budget. It assigns no attack cost or security-strength rating.

All illustrative numbers are for the accounting model alone. No new concrete primitive bound, C refinement, side-channel result, memory-hardness guarantee, multi-user reduction or quantum guarantee follows. The review is internal.

## Verification and retention

The [accepted Actions archive](Results/QSA-LEAN-05_18373800064.zip) contains the exact inputs and logs. All 22 entries in its internal digest list were verified. Each export matched its registered type. All logical dependencies were within the original allowlist. The [checksum list](Results/SHA256SUMS) also covers the original diagnostic archives and the review.

The [first build](https://github.com/QRCS-CORP/QSC/actions/runs/53069024117) stopped on the deprecated `if_pos` name. The [second build](https://github.com/QRCS-CORP/QSC/actions/runs/53069251876) stopped on an unused binder name. Both stopped in ScopeWitnesses before Verify. The final build uses `simp [point]` and renames the universally quantified binder to `_v` in both signatures. The statement freeze records the two text digests. The proposition is unchanged up to renaming. Warnings remain errors. The runner rebuilt prerequisite modules as imports in each clean workspace.

The shared rules and prior construction claims remain separate. The next quantitative application needs evidence for each open premise it uses.
