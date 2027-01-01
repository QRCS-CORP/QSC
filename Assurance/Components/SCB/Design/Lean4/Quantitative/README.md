# QSA-LEAN-07 · SCB quantitative seeded-output guarantees

[Statement register](plan.json) · [Type checks](Verify.lean) · [SCB-05](../Seeded/README.md) · [Shared framework](../../../../../Common/Toolchain/Lean4/Quantitative/README.md)

**Checked on 31 December 2026 Eastern.** [Public QSC run 53083676353](https://github.com/QRCS-CORP/QSC/actions/runs/53083676353) · [Job 164379023270](https://github.com/QRCS-CORP/QSC/actions/runs/53083676353/job/164379023270) · [Measured revision](https://github.com/QRCS-CORP/QSC/commit/068ea7440fd13c4abd4d297d072a0a28da496ec3) · [Evidence review](Results/evidence-review.json)

## Result

In one successful fresh generation, an observer receives either the n bytes produced from a uniform secret seed or n independent uniform bytes. The seed is independent of the observer and the ideal functions. Fix the public parameters, a finite nonempty list of classical strategies, and a public budget of q queries and D bytes across encoded inputs and requested replies. Repeated strategies retain their multiplicity. Repeated calls count again.

Let c denote the pass count (1 to 1,000), k = c + 2, N = 2 raised to the seed width in bits, and L = kq + k(k−1)/2. The ideal-model distinguishing advantage is at most **min(1, L/N)**. For a single fixed environment the bound becomes **min(1, δₛ + δᵤ + L/N)**, conditional on both comparisons and resource coverage.

| Profile | Seed | Rate | Ideal bound for q ≤ 2³² | Assumed upper bound for each of δₛ and δᵤ in the example | Conditional example |
|---|---:|---:|---:|---:|---:|
| SCB-256 | 32 bytes | 136 bytes | < 2⁻²¹⁴ | 2⁻¹³⁰ | ≤ 2⁻¹²⁸ |
| SCB-512 | 64 bytes | 72 bytes | < 2⁻⁴⁷⁰ | 2⁻²⁵⁸ | ≤ 2⁻²⁵⁶ |

The last two columns are hypothetical applications. Neither replacement bound has been established for concrete Keccak. The probabilities are advantages at specified budgets and convey no security-strength rating.

## Checked objectives

| ID | File | What Lean establishes |
|---|---|---|
| L07-01 | [Shared interfaces](ScbRows.lean) | Both profiles preserve their widths, rates, domains and encoded addresses. Installation leaves a total table unchanged. Legal requests receive the requested bytes, repeated prefixes agree, the private loop releases n bytes and the observer respects both budgets. |
| L07-02 | [Probability normalization](ScbProbability.lean) | The original absolute count gap divided by the positive product mass equals the absolute probability difference. The independent experiment cancels its hidden multiplicity. The ideal upper bound agrees with the shared rational expression. |
| L07-03 | [Cost and query criterion](ScbLimits.lean) | Public and private call budgets are separate. The uncapped rational inequality is equivalent to an integer test with an explicit baseline condition. |
| L07-04 | [Two comparisons](ScbTransfer.lean) | One fixed family is used on both sides. The two covered changes in acceptance and the ideal loss control the absolute distinguishing advantage. |
| L07-05 | [Profile applications](ScbExamples.lean) | All admitted pass counts at q ≤ 2³² meet the two ideal ceilings. The two fixed-environment targets follow under their stated premises. Boundary cases cover zero queries, maximum public costs and rejection of excess digest length. |

## Model and scope

The [retained experiment](../Seeded/SeededOutput.lean) uses uniform independent rows for distinct typed addresses. Private assignments persist and every repeated read returns a prefix of its assigned row. The fixed-environment model maps the same inputs to the shared cSHAKE, SHA3 and SHAKE addresses. Fill and final expansion share a single SHAKE stream per encoded key. Neither purpose nor output length changes its address. The fixed table supplies all entries before generation. The loop ignores all placeholder proposals because every address is already assigned.

The two open assumptions bound changes **within** each challenge game.

- δₛ covers switching the seeded experiment, including private generation and public replies, from ideal functions to the fixed family.
- δᵤ covers switching the public replies in the independent-output experiment to the same fixed family.

Both must hold for the covered class of strategies, with eligibility proved for the actual observer. Public costs count the encoded input and requested return for each answered query. The seeded schedule adds one initialization, one fill and one digest per pass, and one expansion. Public calls alone contribute to q in L. The independent-output experiment has no private primitive calls. The private schedule is symbolic accounting. Simulation steps, workspace processing, transcript bytes, challenge generation and any additional costs must be covered by the supplied budgets and prices.

For target 2⁻ᵗ, take an integer w with δₛ + δᵤ ≤ w/N. Put B = w + k(k−1)/2. The certificate (w + L)2ᵗ ≤ N holds exactly when **B2ᵗ ≤ N** and **q ≤ floor((N − B2ᵗ)/(k2ᵗ))**. The first condition rules out a spurious zero-query allowance from truncated subtraction. At q = 0 the conservative pair count remains. Changing the budget requires checking that the replacement estimates still apply.

At the registered example of 1,000 passes, 128 MiB, 64 output bytes, 2³² public queries, 2⁴⁸ bytes of public budget and empty personalization on a 64-bit host, L = 4,303,557,732,093 and private generation has 2,002 scheduled calls. SCB-512 uses QSC's extended parameters.

The source correspondence follows the [SCB-05 encoding review](../Seeded/README.md#correspondence-to-scb) at the preserved QSC revision. This work covers one uniformly seeded output. It excludes seed reuse, low-entropy inputs, multiple releases, updates, exposure of state, allocation-failure leakage, quantum access, side channels, entropy creation and memory-hardness conclusions. The mapping to C is manually reviewed. No compiled equivalence or external certification is claimed.

## Acceptance and retention

Lean checked L07-01 and L07-03 as exact statements and L07-02, L07-04 and L07-05 under the stated assumptions. The accepted job used Lean 4.37.0 on GitHub-hosted Ubuntu 24.04 x86-64 with the qualified workspace, the pinned Mathlib cache and all twelve locked dependencies. It rebuilt 31 unchanged modules as imports. No earlier verification target or qualification control ran.

The internal review matched all 39 registered proof and runner inputs, ten retained inputs, the job record, the five registered types and each axiom report. Logical dependencies were limited to propext, Classical.choice and Quot.sound. The [accepted archive](Results/QSA-LEAN-07_18379755674.zip) contains 86 files. Its SHA-256 digest matched the Actions record and all 85 internal hashes verified.

[Run 53083339380](https://github.com/QRCS-CORP/QSC/actions/runs/53083339380) stopped in ScbProbability before the export checks. The [diagnostic archive](Results/QSA-LEAN-07_18378558179.zip) matched the upload digest and all 80 internal hashes.

The initial proof used `abs_div`, which was unavailable under the qualified imports. The correction derives the equality directly from the two signs of the numerator. The registered propositions and assumptions remained unchanged. The [retention checksums](Results/SHA256SUMS) cover the original archives and the review.
