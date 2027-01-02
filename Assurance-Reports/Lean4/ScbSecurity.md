# How sharing Keccak affects SCB output security

**QSA-LEAN-14 · SCB-256 and SCB-512 · QRCS-CLIPS assurance report**

**The SCB proof now accounts for one Keccak permutation shared by cSHAKE, SHA3 and SHAKE.** Lean verified how the earlier ideal-function guarantee applies to this model. Four numerical estimates remain open, so the result does not establish a security-bit rating.

[Lean 4 reports](README.md) · [SCB design](SCB.md) · [Checked statements](#checked-statements) · [Assumptions](https://github.com/QRCS-CORP/QSC/blob/a323af2cd37147e65c5edb9b07bd934aa48469dc/Assurance/Common/Toolchain/Lean4/ScbSecurity/assumptions.json) · [Evidence review](https://github.com/QRCS-CORP/QSC/blob/a323af2cd37147e65c5edb9b07bd934aa48469dc/Assurance/Common/Toolchain/Lean4/ScbSecurity/Results/evidence-review.json)

## What the observer can learn

An observer receives one string of a chosen public length. In the **seeded** experiment, SCB generates it from a fresh, uniformly random secret seed. In the **uniform** experiment, the string consists of independent random bytes. In both experiments the observer may request public function outputs, see the replies and use them to choose the next request. It then gives a yes or no answer.

The **distinguishing advantage** is the absolute difference between the probabilities of a yes answer in the two experiments. If the observer says yes equally often in both, its advantage is zero. Public replies can affect the answer even when the initial string was uniform. This is why the proof accounts for both experiments.

| Profile | Secret seed | Bytes per rate block | SHA3 digest limit |
|---|---:|---:|---:|
| SCB-256 | 32 bytes | 136 | 32 bytes |
| SCB-512 | 64 bytes | 72 | 64 bytes |

The rate is the number of bytes in one input or output block. The 72-byte XOF rate is a QSC extension. The model covers one successful fresh generation with 1 to 1,000 passes, 1 to 128 MiB of workspace and a positive output length within the selected host limit. The bit length of the customization must also fit that limit.

## How the functions share the same state transition

SCB derives its initial key with named cSHAKE. Each pass uses SHAKE for the fill stream and SHA3 for the workspace digest. SHAKE expands the last key into the released bytes. Separate calls start with fresh sponge state and use the same rule for transforming that state.

The proof checks the complete padded input at each call. The final delimiter identifies named cSHAKE, SHA3 or SHAKE, even when the delimiter and final padding bit occupy the same byte. Within a profile, identical canonical input bytes therefore identify the same function and address. This result concerns input encoding. Distinct inputs can still give equal outputs.

The observer must use complete, correctly padded addresses on every possible branch. It may request a longer prefix of the same stream later. The requested length does not select a new address. Calls that exceed the remaining budget or the digest limit receive no reply and end the interaction with rejection.

### A repeated read

Suppose two public SHAKE requests use the same one-block padded input. The first asks for 64 bytes and the second asks for 100. The first 64 bytes agree. Both requests count against the query limit, and each pays for its full input and requested output.

| Profile | Public byte charge | Absorption blocks | Additional squeeze blocks | Total block charge |
|---|---:|---:|---:|---:|
| SCB-256 | 136 + 64 + 136 + 100 = 436 | 2 | 0 | 2 |
| SCB-512 | 72 + 64 + 72 + 100 = 308 | 2 | 1 | 3 |

The first output block is available after the last absorption. Only the 100-byte read at the 72-byte rate needs another block. These are public query charges. Generation separately schedules two calls per pass plus initialization and final expansion. The work estimate must also cover setup, workspace processing, byte handling and local computation.

## What the proof compares

| Model | How the observer gets replies |
|---|---|
| Fixed Keccak | The integrated SCB model uses the fixed 24-round Keccak-f[1600] definition for all three functions. |
| Shared random permutation | The experiment draws one uniform permutation of the 200-byte state. It keeps this draw for every block of every private and public call. |
| Ideal functions | Each new typed address gets independent random bytes. Returning to an address gives the same bytes, including any prefix used earlier in private generation. |

To compare the last two models, the proof pairs outcomes of the experiments. A valid pairing preserves the full probability distribution of each experiment on its own. The pairing must account for every outcome, including rare ones.

For a paired outcome, compare the observer's strategy, the challenge it sees, the number of available replies and the bytes actually returned at each step. **If these agree, the observer makes the same requests and returns the same answer.** Lean proved this for adaptive requests, early stops, rejection and exhaustion. The difference in acceptance probabilities is therefore at most the probability of a mismatch in the pairing. The proof does not assume that successive permutation calls are independent.

## What remains to be estimated

| Comparison | Seeded challenge | Uniform challenge | Evidence needed |
|---|---|---|---|
| Fixed Keccak to one random permutation | ηₛ | ηᵤ | Bound the change in acceptance probability for every covered observer at the declared cost. |
| One random permutation to ideal functions | δₛ | δᵤ | Supply a valid pairing and bound its probability of mismatch. |

Each term covers the entire interaction in its column. The same finite list of classical strategies must qualify for both challenges at the applicable work charges. The experiment samples the strategy by index independently of the secret and permutation. The observer has no direct access to the sampled permutation, its inverse or other correlated services.

Let **c** be the pass count, **q** the maximum public query count, **h = c + 2**, and **N** the number of possible seeds. N is 2²⁵⁶ for SCB-256 and 2⁵¹² for SCB-512. The earlier ideal-function result contributes **L = (h × q + h × (h − 1) / 2) / N** once.

**Distinguishing advantage ≤ min(1, ηₛ + δₛ + ηᵤ + δᵤ + L).**

For example, with two passes and ten public queries, h is 4. The ideal contribution is (40 + 6) / N, or 46 / N. All four comparison terms still enter the bound. To justify an advantage of at most 2⁻ᵏ, the sum of those terms and L must be at most 2⁻ᵏ for the stated workload. The seed width alone cannot supply that conclusion.

## Limits of the result

This theorem covers a single output from a uniform secret seed. It leaves password entropy, memory hardness, repeated releases, state updates, quantum queries and side channels outside the claim. The [SCB source](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c) and [Keccak source](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c) identify the implementation baseline. Equivalence between the Lean definitions and compiled C remains a separate obligation.

## Checked statements

Lean 4.37.0 checked all 12 registered statements for SCB-256 and SCB-512. The 10 exact results hold throughout the stated models. The 2 conditional results require the specified hypotheses. Each statement ID opens its measured Lean source.

| Statement and source | Class | Result |
|---|---|---|
| [L14-01](https://github.com/QRCS-CORP/QSC/blob/6051423805ed0333e8740d8b6f18c74ee156ea16/Assurance/Common/Toolchain/Lean4/ScbSecurity/ScbDomains.lean) | Exact | Canonical padded bytes determine their typed domain within a profile and span a positive whole number of rate blocks. |
| [L14-02](https://github.com/QRCS-CORP/QSC/blob/6051423805ed0333e8740d8b6f18c74ee156ea16/Assurance/Common/Toolchain/Lean4/ScbSecurity/ScbDomains.lean) | Exact | The named seed call, fill and output streams, and workspace digest all have canonical framing. |
| [L14-03](https://github.com/QRCS-CORP/QSC/blob/6051423805ed0333e8740d8b6f18c74ee156ea16/Assurance/Common/Toolchain/Lean4/ScbSecurity/ScbWorld.lean) | Exact | One state transition supplies every row prefix and legal reply at either rate. |
| [L14-04](https://github.com/QRCS-CORP/QSC/blob/6051423805ed0333e8740d8b6f18c74ee156ea16/Assurance/Common/Toolchain/Lean4/ScbSecurity/ScbWorld.lean) | Exact | Fixed Keccak recovers the integrated SCB passes. Each transition choice preserves the public table and output length. |
| [L14-05](https://github.com/QRCS-CORP/QSC/blob/6051423805ed0333e8740d8b6f18c74ee156ea16/Assurance/Common/Toolchain/Lean4/ScbSecurity/ScbTrace.lean) | Exact | Every answered request on a canonical path has a unique typed address and the total block charge fits the public byte budget. |
| [L14-06](https://github.com/QRCS-CORP/QSC/blob/6051423805ed0333e8740d8b6f18c74ee156ea16/Assurance/Common/Toolchain/Lean4/ScbSecurity/ScbTrace.lean) | Exact | Agreement on delivered prefixes preserves the adaptive trace and decision, including exhaustion and rejection. |
| [L14-07](https://github.com/QRCS-CORP/QSC/blob/6051423805ed0333e8740d8b6f18c74ee156ea16/Assurance/Common/Toolchain/Lean4/ScbSecurity/ScbGames.lean) | Exact | One permutation, one strategy index and one seed or uniform string determine a draw. A nonempty strategy list gives a positive sample count. |
| [L14-08](https://github.com/QRCS-CORP/QSC/blob/6051423805ed0333e8740d8b6f18c74ee156ea16/Assurance/Common/Toolchain/Lean4/ScbSecurity/ScbGames.lean) | Exact | Matching the strategy, challenge and delivered replies preserves the trace and decision. The ideal experiment has the original SCB reference probability. |
| [L14-09](https://github.com/QRCS-CORP/QSC/blob/6051423805ed0333e8740d8b6f18c74ee156ea16/Assurance/Common/Toolchain/Lean4/ScbSecurity/ScbGames.lean) | Exact | For each pairing that preserves both distributions, the difference in acceptance probabilities is at most the probability of a mismatch. |
| [L14-10](https://github.com/QRCS-CORP/QSC/blob/6051423805ed0333e8740d8b6f18c74ee156ea16/Assurance/Common/Toolchain/Lean4/ScbSecurity/ScbReduction.lean) | Exact | Every covered observer respects the query, byte and block limits with unambiguous domains under the fixed or sampled transition. |
| [L14-11](https://github.com/QRCS-CORP/QSC/blob/6051423805ed0333e8740d8b6f18c74ee156ea16/Assurance/Common/Toolchain/Lean4/ScbSecurity/ScbReduction.lean) | Conditional | The two estimates for each game imply the replacement hypothesis of QSA-LEAN-07 for the same observer class. |
| [L14-12](https://github.com/QRCS-CORP/QSC/blob/6051423805ed0333e8740d8b6f18c74ee156ea16/Assurance/Common/Toolchain/Lean4/ScbSecurity/ScbReduction.lean) | Conditional | Adding the four estimates and one ideal loss bounds the advantage for fixed Keccak. If their sum is at most 2⁻ᵏ, so is the advantage. |

## Verification and retention

QRCS used the public QSC Ubuntu 24.04 x86-64 runner. The [registered plan](https://github.com/QRCS-CORP/QSC/blob/6051423805ed0333e8740d8b6f18c74ee156ea16/Assurance/Common/Toolchain/Lean4/ScbSecurity/plan.json) at [revision 60514238](https://github.com/QRCS-CORP/QSC/commit/6051423805ed0333e8740d8b6f18c74ee156ea16) identifies 12 propositions and 26 retained inputs. The successful job built 76 dependency modules and 5 new model modules. Each new declaration has a separate type and logical dependency report. No completed declaration check or toolchain qualification control ran again.

| Run | Outcome | Original archive | Verified member hashes |
|---|---|---|---:|
| [53215784188](https://github.com/QRCS-CORP/QSC/actions/runs/53215784188) | Success | [18431699351](https://github.com/QRCS-CORP/QSC/blob/a323af2cd37147e65c5edb9b07bd934aa48469dc/Assurance/Common/Toolchain/Lean4/ScbSecurity/Results/QSA-LEAN-14_18431699351.zip) | 122 |

The internal review matched the run, job, commit, toolchain, archive digest, member hashes and registered theorem types. The accepted declarations use only the permitted logical foundations. The earlier SCB and Keccak evidence remains unchanged.

[Review and member digests](https://github.com/QRCS-CORP/QSC/blob/a323af2cd37147e65c5edb9b07bd934aa48469dc/Assurance/Common/Toolchain/Lean4/ScbSecurity/Results/evidence-review.json) · [Archive checksums](https://github.com/QRCS-CORP/QSC/blob/a323af2cd37147e65c5edb9b07bd934aa48469dc/Assurance/Common/Toolchain/Lean4/ScbSecurity/Results/SHA256SUMS) · [Qualified toolchain](https://github.com/QRCS-CORP/QSC/blob/7980e2eb5df5394ffd83b80d5ac5c583d4c890d5/Assurance/Common/Toolchain/Lean4/Results/qualification-review.json) · [Prior integration](https://github.com/QRCS-CORP/QSC/blob/7980e2eb5df5394ffd83b80d5ac5c583d4c890d5/Assurance/Common/Toolchain/Lean4/Integration/README.md) · [Shared permutation](https://github.com/QRCS-CORP/QSC/blob/7980e2eb5df5394ffd83b80d5ac5c583d4c890d5/Assurance/Common/Toolchain/Lean4/KeccakSecurity/PermutationLaw.lean)

## Reading the result alongside the native evidence

This group contains ten exact statements and two conditional statements. The SCB implementation measurements record the tested allocation and generation behaviour. See the [declaration and run index](Evidence.md#scb-shared-function-security) and the [implementation catalogue](../README.md#component-reports). The counts above cover the mathematical review only.
