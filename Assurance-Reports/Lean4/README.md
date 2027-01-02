# What the Lean 4 proofs establish

[QSC assurance](../README.md) · [Find a theorem](Evidence.md) · [Proof rules](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/QRCS_Lean_4_Cryptographic_Assurance_Standard_v1.0.md)

QRCS used Lean 4 to check **144 statements** about four cryptographic constructions and the functions they share. The proofs establish how the designs process data and what security guarantees follow under specified conditions. They also identify the decisions an application must make, from allocating a unique nonce to withholding plaintext until a tag verifies.

## Reading the verification record

A statement receives one entry in the [proof directory](Evidence.md), even if its evidence spans two runs. The directory identifies 144 distinct statements and links them to 34 review records. For [QSA-LEAN-10](Evidence.md#keccak-sha-3-and-shake), the original job ended in failure after a generated type was cut short. The review retained the eight completed checks. A separate job checked the corrected type of the remaining statement, L10-01.

For implementation behaviour, use the [component measurements](../README.md#component-reports). The mathematical and native records use different inputs and report different kinds of results.

## Choose a construction

| Design | Question answered | What matters to the caller |
|---|---|---|
| [QMAC](QMAC.md) | Will a message have the same tag if it arrives in chunks? | Yes, for the same inputs. Use a distinct nonce for every new tag under a given key and verify the full tag. |
| [SCB](SCB.md) | How much workspace does generation require, and how does the model use it? | Each line has one destination per pass. Memory and work counts describe the selected parameters. The output guarantee assumes a uniform secret seed. |
| [RCS](RCS.md) | When do the peers recover the same data and reach the same counter position? | Both peers must follow the admitted call schedule. Account for the unused end of every partially consumed block. |
| [CSX](CSX.md) | Does a change of round count select a new key domain? | The derivation inputs can be identical. Keep the 20-round and 40-round profiles in separate key domains. |

**Two kinds of proof.** An *exact* result establishes an equality, invariant or mathematical bound throughout the stated domain. A *conditional* result proves that a conclusion follows if its premises hold. For example, Lean checked which bytes supply the QMAC keys. A forgery estimate also needs a bound on how well those bytes approximate the ideal distribution. The [QMAC derivation report](KeccakSecurity.md) explains which two estimates can supply this bound. The [security framework](Quantitative.md) explains how these assumptions affect a numerical claim.

## Where the 144 statements come from

| Published work | Exact | Conditional | Total |
|---|---:|---:|---:|
| Original construction objectives, QSA-LEAN-01 through 04 | 16 | 6 | 22 |
| [Shared definitions and probability accounting](Quantitative.md), QSA-LEAN-05 | 3 | 1 | 4 |
| [Construction-specific bounds](Evidence.md#quantitative-results), QSA-LEAN-06 through 09 | 11 | 11 | 22 |
| [Keccak, SHA-3 and SHAKE](Primitives.md#keccak-and-the-sponge), QSA-LEAN-10 | 9 | 0 | 9 |
| [cSHAKE, KMAC and KMACXOF](Primitives.md#customization-and-authentication), QSA-LEAN-11 | 14 | 0 | 14 |
| [Connections to all four constructions](Integration.md), QSA-LEAN-12 | 17 | 0 | 17 |
| [Keccak security model and QMAC key derivation](KeccakSecurity.md), QSA-LEAN-13 | 6 | 2 | 8 |
| [SCB shared-function security](ScbSecurity.md), QSA-LEAN-14 | 10 | 2 | 12 |
| [RCS shared-function security](RcsSecurity.md), QSA-LEAN-15 | 13 | 5 | 18 |
| [CSX shared-function security](CsxSecurity.md), QSA-LEAN-16 | 13 | 5 | 18 |
| **Distinct registered statements** | **112** | **32** | **144** |

Each declaration counts once, even when it covers several profiles. Helper lemmas, illustrative execution cases and toolchain controls have separate records. The [original objective list](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/objectives.json) fixes the initial 22 contracts. The [evidence directory](Evidence.md) gives their checked outcomes and the later results.

## How to read a proof alongside implementation evidence

The design baseline is [QSC 58fcb80](https://github.com/QRCS-CORP/QSC/tree/58fcb80c538a777565c114372eb74ced3dc500fe). The Lean definitions represent fields, byte strings, states and operations mathematically. A proof ranges over all inputs admitted by its statement. For example, the streaming theorem covers arbitrary valid partitions, including partitions that were never selected as test vectors.

The [implementation reports](../README.md#component-reports) identify the C functions, compilers, platforms and measured revisions. A reviewer using another revision should compare the relevant source and configuration before applying those results. The source mapping is a technical review. Establishing equivalence between the complete C implementation and a Lean model requires a separate refinement proof.

The security results use classical, single-key or single-seed experiments. They give bounds for stated workloads and assumptions. The [assumption register](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Quantitative/assumptions.json) records the estimates still needed for concrete security-bit ratings.

## How the checker was qualified

On 30 December 2026, all seven QSA-LEAN-00 controls produced the expected outcome on the public QSC Ubuntu 24.04 x86-64 runner. The environment used Lean 4.37.0, Lake and pinned dependencies. Four deliberate negative cases checked that the review could reject an invalid submission.

| Control | Expected and observed behavior |
|---|---|
| L00-01 | Lean accepted a valid arithmetic proof. |
| L00-02 | Lean loaded Mathlib and verified a primality statement. |
| L00-03 | Lean checked the support of a finite sampler using VCVio. |
| L00-04 | Lean rejected an incorrect equality. |
| L00-05 | The audit detected a theorem that depended on an unfinished helper. |
| L00-06 | The audit detected an unapproved axiom through a dependency. |
| L00-07 | The audit rejected a missing theorem report. |

The checker compares each exported result with its registered type and reports logical dependencies. The approved foundation permits `propext`, `Classical.choice` and `Quot.sound`. Cryptographic assumptions appear as explicit hypotheses for the reader to evaluate.

[Qualification review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Results/qualification-review.json) · [Retained control run](https://github.com/QRCS-CORP/QSC/actions/runs/52838402273) · [Control archive](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Results/QSA-LEAN-00_18275863915.zip)
