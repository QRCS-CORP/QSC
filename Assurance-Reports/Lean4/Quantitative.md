# How to interpret a security bound

[Lean 4 assurance](README.md) · [Assumption register](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Quantitative/assumptions.json) · [Statement index](Evidence.md#quantitative-results)

**Lean proves how stated assumptions and a workload limit a probability.** The four shared statements in QSA-LEAN-05 define the accounting rules. The next 22 apply them to QMAC, SCB, RCS and CSX. A probability has meaning only for the stated event, key or seed distribution, number of attempts and allowed operations.

## Identify the event first

| Question | What the number measures | What to count |
|---|---|---|
| Can someone forge a [QMAC](QMAC.md) tag? | The chance of at least one new, valid submission being accepted. An exact replay does not qualify. | Distinct nonces used to issue tags, maximum framed message length and every full-tag check, including repeats. |
| Can an observer recognize [SCB](SCB.md) output? | The difference between the observer's success probabilities with one seeded output and with independent random bytes. | Seed width, passes, output length, query count and bytes exchanged with the modeled functions. |
| Can an observer tell which message [RCS](RCS.md) or [CSX](CSX.md) encrypted? | The absolute difference between the chance of a correct guess and one half. | Encryption calls, blocks actually consumed, authenticated bytes, verification attempts and the public schedule. |
| Can an observer get an altered record accepted? | The chance of accepting at least one new forgery. | Whether the context is fresh or retained, every verification attempt and every disclosed checkpoint tag. |

The privacy measure stops at one half because a fair guess already succeeds half the time. A probability or an absolute difference between two probabilities can reach one. These limits apply after adding the relevant contributions.

## A worked example

Suppose the longest QMAC message is 64 bytes and at most eight full tags are checked. The degree limit is the number of complete 32-byte message blocks plus two for framing. In this example that gives four. The ideal contribution is at most **8 × 4 / 2²⁵⁶ = 2⁻²⁵¹**.

For the keyed construction, the proof adds an allowance for how well an observer could distinguish the derived pair of values from independent uniform values. Call that allowance ε. The full bound is the smaller of one and **ε + 2⁻²⁵¹**. A reviewer needs evidence for ε under the same resources and key-use conditions. The exponent 251 describes one term in this example. It is not a rating for QMAC.

The [QSA-LEAN-13 proof](KeccakSecurity.md) derives a sufficient allowance ε = η + δ for QMAC. It separates the comparison with an ideal permutation from the comparison with a random table. Each estimate must cover the relevant experiment.

## How the shared proof works

In [QSA-LEAN-14](ScbSecurity.md), SCB uses one permutation for cSHAKE, SHA3 and SHAKE. For each challenge, seeded or uniform, the proof needs two estimates. The first bounds the change in acceptance when a random permutation replaces fixed Keccak. The second bounds how often a pairing with the ideal function experiment fails to preserve the same observations. The four terms enter the final bound alongside one copy of the ideal SCB term. The [SCB assumption register](https://github.com/QRCS-CORP/QSC/blob/a323af2cd37147e65c5edb9b07bd934aa48469dc/Assurance/Common/Toolchain/Lean4/ScbSecurity/assumptions.json) records the estimates still needed.

In [QSA-LEAN-15](RcsSecurity.md), the RCS proof accounts for cSHAKE key derivation and KMAC authentication in one Keccak environment. Each comparison uses one permutation for all blocks and calls of the operation under study. Other simulated operations stay fixed. The fresh authenticated-encryption bound counts joint derivation twice, once for privacy and once for integrity. A retained context requires a tag estimate for complete histories, including prior checkpoints. The [RCS assumption register](https://github.com/QRCS-CORP/QSC/blob/7fd19048968815942a47b6ec81e2302c40c5cdc4/Assurance/Common/Toolchain/Lean4/RcsSecurity/assumptions.json) records the remaining premises for each context policy.

In [QSA-LEAN-16](CsxSecurity.md), CSX uses the same Keccak transition for cSHAKE and KMAC. Each experiment fixes one master key, one 14-byte effective name and one round count. The keystream estimate must cover the selected round count. The authentication estimate must cover either complete fresh records or full checkpoint histories, as applicable. The [CSX assumption register](https://github.com/QRCS-CORP/QSC/blob/5acdf8b172bc7d9377343717dc8be69d466cc8c8/Assurance/Common/Toolchain/Lean4/CsxSecurity/assumptions.json) lists the comparisons for each policy.

A comparison replaces one operation with an ideal one and measures the change in the probability of the same event. A *gap* is an upper bound on that change. To use several comparisons together, each must cover the strategies and work used by the next step. An implementation equation alone supplies no numerical gap.

| ID | Checked result | Why it matters |
|---|---|---|
| [L05-01](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Quantitative/SharedPrimitives.lean) | Exact relationships between prefixes, key slices and state after output. | Both keys come from one derivation. Continuing after a tag uses the state left by that operation. |
| [L05-02](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Quantitative/AssumptionRegister.lean) | Exact rules for assigning work and tracking distinct requirements. | Repeated prefix visits count again. Fresh and continuing tags require different assumptions. |
| [L05-03](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Quantitative/QuantitativeBounds.lean) | Conditional transfer of bounds across covered comparisons. | Adding the gaps and the final ideal term gives a bound for the starting experiment. The proof also checks the rule for expressing a threshold as a power of two. |
| [L05-04](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Quantitative/ScopeWitnesses.lean) | Exact examples at the limits of the definitions. | Zero checks, one pass, single queries and an exact budget boundary give concrete examples of the accounting rules. |

## What an application must supply

1. **Choose one setting.** Fix the profile, a uniform secret key or seed, the public parameters and the classical experiment. Use the same environment throughout.
2. **Describe the permitted calls.** Specify nonce use, message sizes, counter intervals, the verification policy and the schedule. The cipher reports distinguish fresh records from a context reused across checkpoints.
3. **Count all the work.** Include setup, local computation, operations, blocks and bytes at the stated costs. Charge partial encryption blocks separately for each call. For retained histories, include repeated visits to earlier records.
4. **Justify every estimate.** Match the primitive, profile, conditions and cost of each comparison to the strategies it must cover. For SCB the change to the real functions affects both sides of the comparison. For fresh authenticated encryption, the key-derivation estimate contributes separately to privacy and authentication.
5. **State the result in its original units.** Report the event, upper bound and workload together. When a value is illustrative, identify the assumed inputs next to it.

The [registered hypotheses](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Quantitative/assumptions.json) give the precise terms. The [integration proofs](Integration.md) establish which shared functions the four models call. Their byte-level equalities leave the numerical estimates visible for separate assessment.

[Verification record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Quantitative/Results/evidence-review.json) · [Registered statements](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Quantitative/plan.json) · [Public run](https://github.com/QRCS-CORP/QSC/actions/runs/53069440475)

## Reading the result alongside the native evidence

The original construction objectives and the later quantitative statements have separate identifiers. The table distinguishes conclusions that follow from the definitions from those that still require assumptions. See the [declaration and run index](Evidence.md#quantitative-results) and the [implementation catalogue](../README.md#component-reports). The counts above cover the mathematical review only.
