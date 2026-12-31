# SCB-03 · Cost accounting

**Checked exact · 2026-12-30 Eastern · QSA-LEAN-02 · QRCS-LEAN-1.0**

A successful generation holds one workspace and at most one index table at a time. Each additional pass adds the same number of input bytes while the peak stays fixed. At 128 MiB and 1,000 passes the peak is 136 MiB or 144 MiB, and the full-workspace calls alone supply 62.5 TiB to SHA3.

[Theorem](CostAccounting.lean) · [Registered type](Verify.lean) · [Measured revision](https://github.com/QRCS-CORP/QSC/commit/85f856a290d9b0bd12b387abb37b4e03186add9a) · [Public run 52892735245](https://github.com/QRCS-CORP/QSC/actions/runs/52892735245) · [Job 163748437133](https://github.com/QRCS-CORP/QSC/actions/runs/52892735245/job/163748437133) · [Evidence review](Results/evidence-review.json) · [Retained ZIP](Results/QSA-LEAN-02_SCB-03_18300236310.zip)

## Exact quantities

Let m be the memory cost in MiB, c the CPU iteration count, B = m × 2²⁰ bytes, L = B / 64 lines and w the size of a size_t in bytes. The [public domain](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.h#L104-L137) is 1 ≤ m ≤ 128, 1 ≤ c ≤ 1000, with w equal to 4 or 8. Both SCB-256 and SCB-512 enter the same guarded loop.

| Quantity | Exact value | At m = 128, c = 1000 |
|---|---:|---:|
| Peak requested heap, 32-bit size_t | B + 4L | 136 MiB |
| Peak requested heap, 64-bit size_t | B + 8L | 144 MiB |
| Index bytes in one pass | 16L | 32 MiB |
| Full-workspace updates in one pass | 4m | 512 |
| Full-workspace input in one pass | 4mB | 64 GiB |
| Full-workspace input over all passes | c × 4m × B | 62.5 TiB |

**Peak allocation.** [CostHeap](CostHeap.lean) tracks live and peak byte counts. [Generation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c#L205-L243) allocates B once. Each [fill](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c#L73-L78) requests Lw bytes for its index table and [releases the table](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c#L120-L124) before returning. The proof shows the first fill attains B + Lw. Every later fill returns to B live bytes with that same peak. After the workspace release, zero bytes remain live across these two allocations. Both peak sizes fit their respective size_t widths.

**Index fields.** [CostTranscript](CostTranscript.lean) follows the [copy and hash loop](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c#L93-L117). The [encoder](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/intutils.c#L738-L750) emits eight octets in increasing order of significance. At step i, the fields are the position i and destination line f(i), each representable in 64 bits. The copy uses byte offset 64f(i). Even with a four-byte table entry, the two LE64 updates together contribute 16 bytes. [CostPasses](CostPasses.lean) relates each pair to the corresponding event in the [verified scatter schedule](../Scatter/ScatterSchedule.lean).

**Workspace input.** The [64-byte line](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/memutils.h#L88-L91) divides the 256 KiB interval into 4096 copies. After n completed copies the projected index length is 16n and the full-workspace calls have supplied ⌊n / 4096⌋ × B bytes. As L = 4096 × 4m, the last copy triggers a full update. Each pass restarts the counter. Lean sums the actual per-line lengths across the c lists of events.

## Boundary cases

These examples follow from the universal proof. No additional tests were executed.

| Case | Consequence |
|---|---|
| SCB-256, m = 1, c = 1 | The 32-bit and 64-bit peaks are 1,114,112 and 1,179,648 bytes. The pass supplies 262,144 index bytes and 4 MiB of workspace input. |
| After 4095, 4096 and 4097 copies | The cumulative number of full updates in the current pass is 0, 1 and 1 respectively. |
| Two passes at m = 1 | The first table has been freed before the second allocation. The peak stays fixed while the workspace input reaches 8 MiB. |
| SCB-512, m = 128, c = 1000 | Each pass visits 2,097,152 lines. The 512,000 workspace updates supply 68,719,476,736,000 bytes in all. |

## Source review and limits

The [specification, section 3.3](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/scb_specification.pdf), [reference](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/SCB/References/reference.py#L27-L43) and [cost model](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/SCB/Design/cost_model.py) support these counts. The proof follows the measured C source on two presentation differences in the [formal paper](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/scb_formal.pdf). Algorithm 2 frees the workspace after output expansion. C frees it before expansion. Section 3.3 groups the two input categories in its displayed formula. Algorithm 4, C and the reference interleave workspace calls with the index pairs at each checkpoint. These choices preserve the counts. SCB-03 does not establish equivalence of different transcript orderings.

Peak bytes exclude allocator overhead, stack, caller storage and unrelated allocations. Cumulative bytes are logical SHA3 inputs. The workspace count excludes index fields, the per-pass key and padding. Neither count measures elapsed time or physical traffic. This result applies to successful generation. Allocation failure, compiled C equivalence and memory hardness are outside it.

## Review and retention

A second internal Codex reviewer checked the [frozen objective](../../../../../Common/Toolchain/Lean4/objectives.json), proposition, domain and manual source mapping. [CostBase](CostBase.lean) reuses the arithmetic from [SCB.lean](../SCB.lean). The [workflow](https://github.com/QRCS-CORP/QSC/blob/85f856a290d9b0bd12b387abb37b4e03186add9a/.github/workflows/assurance-qsa-lean-02-cost.yml) verified the [SCB-02 evidence](../Scatter/Results/evidence-review.json) and compiled three unchanged scatter dependencies alongside six SCB-03 modules. The only registered export checked was QRCS.SCB.costAccounting. No shared controls, prior export checks, native tests or cost-model scripts ran.

One public GitHub-hosted Ubuntu 24.04 x86-64 job succeeded on attempt 1. The runner verified the Lean 4.37.0 release digest, the qualified workspace revision and 12 package pins. It used bundled Std without external package builds or a Mathlib cache. The [review](Results/evidence-review.json) covers the complete type, 11 [registered inputs](plan.json), the allowed axioms (Classical.choice, Quot.sound, propext), 30 ZIP members and 29 internal hashes. The [claim record](../claims.json) binds the result to the source and model digests.

**Original archive SHA-256**

`87c474d3350eedc77724e2b08d67a0a5bd93d0c7de0e590ca4744b54a0efb922`

Verify the component and the retained artifact from a Linux checkout without running Lean.

```bash
set -euo pipefail
cd Assurance/Components/SCB/Design/Lean4
sha256sum -c SHA256SUMS
work=$(mktemp -d)
unzip -q Cost/Results/QSA-LEAN-02_SCB-03_18300236310.zip -d "$work"
(cd "$work" && sha256sum -c SHA256SUMS)
```
