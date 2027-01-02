# SCB workspace use and seeded output

**Lean verified how SCB fills its workspace, how much data it hashes and which bytes it releases.** The proofs distinguish peak allocation from the cumulative volume processed over repeated passes. A separate probability result describes how closely one output from a uniformly random secret seed resembles random bytes under the stated assumptions.

[Lean 4 assurance](README.md) · [QSC assurance](../README.md) · [Shared functions](Primitives.md) · [Security assumptions](Quantitative.md) · [Integration](Integration.md)

**14 statements through QSA-LEAN-12** · 10 exact and 4 conditional · Lean 4.37.0

The [SCB security report](ScbSecurity.md) covers 12 further statements in QSA-LEAN-14. The proof directory counts them separately.

## From seed to output

SCB uses a public memory setting of 1 to 128 MiB and a pass count of 1 to 1,000. The seed width selects the profile. The rate is the number of bytes processed in one sponge block.

| Profile | Seed and working key | Rate | Bytes copied from each output block |
|---|---|---|---|
| SCB-256 | 32 bytes | 136 bytes | 64 |
| SCB-512 | 64 bytes | 72 bytes | 64 |

1. **Initialize.** Derive the working key with cSHAKE using the eight-byte name `SCB v1.d` and the supplied customization. The 72-byte rate uses QSC’s extended XOF parameters.
2. **Fill.** Start with one zeroed workspace. Each pass reads a SHAKE stream from the current key. Each line takes the first 64 bytes of the next full rate block. The public scatter order determines where the line goes.
3. **Commit.** Begin the SHA3 input with the current key. After each write, absorb the position and destination as two little-endian 64-bit values. After every 4,096th write, also absorb the entire current workspace. A completed pass replaces the key with the digest and keeps the workspace for the next pass.
4. **Release.** SHAKE expands the last committed key. The caller receives exactly the requested positive number of bytes. Any bytes beyond that length in the destination remain unchanged.

A separate state update hashes the current key followed by a positive-length seed. The state proof covers the update operation. The probability result below concerns fresh generation.

## Where the bytes go

For a workspace of m MiB, let B = m × 2²⁰ bytes, L = B / 64 lines and a = 4m lanes. For each zero-based input index i, the destination line is **⌊i / a⌋ + 4,096 × (i mod a)**. The inverse recovers i from destination j as **⌊j / 4,096⌋ + a × (j mod 4,096)**.

At 1 MiB there are four lanes. The first five writes visit lines 0, 4,096, 8,192, 12,288 and 1. The inverse and range proofs establish that every line receives exactly one write per fill, every byte falls inside the allocation and the relative write addresses depend only on public inputs.

### Capacity planning

The generation buffer stays allocated while each fill holds its index table. With w bytes per index, the two allocations peak at B + Lw bytes. Each pass contributes 16L index bytes and a further 4mB bytes of whole-workspace input to SHA3.

| Quantity | 1 MiB setting | 128 MiB setting |
|---|---|---|
| Peak with 4-byte indices | 1.0625 MiB | 136 MiB |
| Peak with 8-byte indices | 1.125 MiB | 144 MiB |
| Index fields per pass | 256 KiB | 32 MiB |
| Full workspace absorptions per pass | 4 | 512 |
| Whole-workspace SHA3 input per pass | 4 MiB | 64 GiB |

At 128 MiB and 1,000 passes, the workspace alone contributes **62.5 TiB of cumulative hash input**. Peak allocation with 8-byte indices stays at **144 MiB**. These figures count the modeled allocations and logical hash input. Stack space, allocator overhead, physical memory traffic and elapsed time require separate measurements.

### What survives an allocation failure

| Failure | Context after return | Caller’s output buffer |
|---|---|---|
| Initial workspace allocation | Unchanged | Unchanged |
| Index allocation after j completed passes | Retains the j committed key updates | Unchanged |

The model assumes exclusive access to a live context, valid buffers and lengths representable on the selected 32-bit or 64-bit host. When handling a failed request, account for any completed key updates even if the output buffer is unchanged.

## When the output bound applies

The experiment fixes the public settings and compares one successful generation from a secret, independent, uniformly random seed with an independent random string of equal length. The observer may adapt its requests within a fixed number of calls and a fixed total byte budget. Its advantage is the absolute difference between the probabilities that it accepts in the two experiments.

For c passes, let k = c + 2 count the seed, initial key and c pass keys. Let q be the public query limit and N the number of possible seeds, either 2²⁵⁶ or 2⁵¹². Define A = kq + k(k − 1)/2. The second term counts pairs among the k hidden values.

| Setting | Upper bound on distinguishing advantage |
|---|---|
| Ideal functions with a consistent output for each encoded input | min(1, A / N) |
| A fixed family of functions with both comparison estimates established | min(1, Dₛ + Dᵤ + A / N) |

The first comparison, Dₛ, covers the change from ideal functions to the fixed family in generation and public replies. The second, Dᵤ, covers public replies when the challenge is already uniform. Both estimates must cover the same family and the permitted classical strategies. Repeated SHAKE requests for one encoded key use prefixes of the same stream. Private generation uses 2c + 2 scheduled calls in addition to the public queries.

For observers that use canonical inputs on every branch and meet the work limits, the [shared-function proof](ScbSecurity.md) gives sufficient allowances **Dₛ = ηₛ + δₛ** and **Dᵤ = ηᵤ + δᵤ**. The first bounds the change in acceptance when one random permutation replaces fixed Keccak across all three functions. The second bounds how often a pairing with the ideal function experiment fails to keep the observer’s inputs and replies in agreement. The observer can query the functions even when the challenge is uniform.

**Numerical example.** At up to 2³² public queries across all admitted pass counts, the ideal contribution is below 2⁻²¹⁴ for SCB-256 and below 2⁻⁴⁷⁰ for SCB-512. For SCB-256, assuming each of Dₛ and Dᵤ contributes at most 2⁻¹³⁰ yields a total bound of 2⁻¹²⁸. The four terms needed to justify these two allowances remain open.

This result concerns a uniform seed and one successful output. Password entropy, repeated releases, exposed state, update histories and alternative algorithms’ memory requirements need separate analyses. The exact cost figures describe the specified SCB algorithm.

## Proof and evidence index

The SCB model follows [QSC source](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c) and its [public interface](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.h) at revision `58fcb80`. The source mapping is a manual review. Lean checks the mathematical model. The linked records identify the statement, assumptions, source hashes and verification job.

Each ID opens the Lean declaration file. **Exact** results cover every case in the stated domain. **Conditional** results require the named assumptions.

### Construction

[Design report](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/README.md) · [Claim register](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/claims.json)

| Proof | Class | What the proof establishes | Evidence |
|---|---|---|---|
| [SCB-01](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/State/StateEncoding.lean) | Exact | The seed width selects the correct rate and key length. Initialization and update use the specified byte encodings and length guards. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/State/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/State/Results/evidence-review.json) |
| [SCB-02](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/Scatter/ScatterBijection.lean) | Exact | The scatter order is invertible, covers every line once and keeps every write inside the workspace. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/Scatter/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/Scatter/Results/evidence-review.json) |
| [SCB-03](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/Cost/CostAccounting.lean) | Exact | Allocation lifetimes and write counts determine the peak memory and cumulative SHA3 input. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/Cost/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/Cost/Results/evidence-review.json) |
| [SCB-04](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/Generation/Generation.lean) | Exact | The algorithm preserves the workspace between passes, commits only completed keys and gives the specified output or failure behavior. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/Generation/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/Generation/Results/evidence-review.json) |
| [SCB-05](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/Seeded/SeededOutput.lean) | Conditional | One uniformly seeded output satisfies the stated bound when the modeled functions are ideal. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/Seeded/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/Seeded/Results/evidence-review.json) |

### Quantitative results

[Derivations and examples](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/Quantitative/README.md) · [Checked statements](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/Quantitative/Results/evidence-review.json)

| Proof | Class | What the proof establishes |
|---|---|---|
| [L07-01](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/Quantitative/ScbRows.lean) | Exact | The shared interface preserves encoded addresses, repeated prefixes, requested output lengths and public query limits. |
| [L07-02](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/Quantitative/ScbProbability.lean) | Conditional | Normalizing the finite outcome counts yields the probability difference in the ideal experiment. |
| [L07-03](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/Quantitative/ScbLimits.lean) | Exact | Separate private and public call counts give the exact arithmetic criterion for meeting a target query budget. |
| [L07-04](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/Quantitative/ScbTransfer.lean) | Conditional | Two covered comparisons transfer the ideal result to one fixed family of functions. |
| [L07-05](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/SCB/Design/Lean4/Quantitative/ScbExamples.lean) | Conditional | Both profiles satisfy the registered ideal ceilings and the illustrative targets under the specified estimates. |

### Integration with the shared primitives

[Integration report](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/README.md) · [Checked statements](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/Results/evidence-review.json)

| Proof | Class | What the proof establishes |
|---|---|---|
| [L12-04](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/ScbIntegration.lean) | Exact | The sponge consumes the encoded address once and returns the specified prefix for every admitted request. |
| [L12-05](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/ScbIntegration.lean) | Exact | Named cSHAKE, SHAKE and SHA3 implement initialization, fill, output expansion and pass digests at the profile rate. |
| [L12-06](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/ScbIntegration.lean) | Exact | Workspace lines and arbitrary output lengths agree with the corresponding SHAKE reads. |
| [L12-07](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/ScbIntegration.lean) | Exact | The repeated workspace and key transitions produce the same bytes and length as the quantitative release model. |

## Corresponding implementation record

All 30 jobs and 104 named groups passed for the two measured profiles, SCB-256 and SCB-512. The [SCB implementation report](../Components/SCB.md) identifies the tested builds and procedures. The [proof directory](Evidence.md) lists the checked statements separately. A match on a recorded input cannot by itself establish correspondence between the whole implementation and the mathematical model.
