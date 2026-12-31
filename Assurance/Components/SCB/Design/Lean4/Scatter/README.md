# SCB-02 · Scatter bijection

**Checked exact · 2026-12-30 Eastern · QSA-LEAN-02 · QRCS-LEAN-1.0**

Every successful scatter fill writes each workspace byte exactly once. For the same public memory and CPU costs, the ordered table slots, relative write offsets and copy lengths agree even if every copied byte changes.

[Theorem](ScatterBijection.lean) · [Registered type](Verify.lean) · [Measured revision](https://github.com/QRCS-CORP/QSC/commit/86ed8b5ab9679262dd5920e48b2beddb805ab98d) · [Public run 52891025676](https://github.com/QRCS-CORP/QSC/actions/runs/52891025676) · [Job 163742784612](https://github.com/QRCS-CORP/QSC/actions/runs/52891025676/job/163742784612) · [Evidence review](Results/evidence-review.json) · [Retained ZIP](Results/QSA-LEAN-02_SCB-02_18299223693.zip)

## Index and inverse

Let m be the memory cost in MiB, B = m × 2²⁰ the workspace size in bytes, L = B / 64 the number of lines and k = 4m the lane count. Both maps act on the same finite interval [0, L).

| Question | Answer |
|---|---|
| Which line receives copy i? | f(i) = ⌊i / k⌋ + 4096 × (i mod k) |
| Which copy wrote line t? | g(t) = ⌊t / 4096⌋ + k × (t mod 4096) |
| Which copy wrote byte b? | Copy g(⌊b / 64⌋), at offset b mod 64 within that copy |

[ScatterTable](ScatterTable.lean) derives the lane count from the [nested loops](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c#L19-L49). With the [64-byte line size](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/memutils.h#L88-L91) and [256 KiB divisor](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.h#L104-L137), the quotient is 4m. It is positive for every supported cost, so the one-lane fallback is unreachable. The table has 4096 rows. Row r, lane j writes slot kr + j with value r + 4096j. Lean proves that each slot has exactly one such pair and that the stored value equals f(kr + j).

[ScatterPerm](ScatterPerm.lean) proves both inverse identities and the existence and uniqueness of a visit to each line. [ScatterBytes](ScatterBytes.lean) proves that the half-open intervals [64f(i), 64f(i) + 64) are disjoint and cover [0, B). The exclusive end may equal B. The line count, workspace size, last byte and exclusive end fit both 32-bit and 64-bit size_t.

## Public parameters and scope

[ScatterSchedule](ScatterSchedule.lean) models [the copy loop](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c#L73-L100) using a separately populated table for each pass. The table condition states the assignments made by the two nested loops. Lean exhibits a table satisfying them and shows that any such table gives the same values at all slots the fill reads.

Each event records one logical copy. The proof retains the slot, relative destination offset and width in execution order, with pass boundaries. It permits arbitrary 64-byte payloads for every step. The trace contains c passes of L copies each, for all natural c, including all [public CPU costs](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c#L205-L238) from 1 to 1000. The memory domain is 1 through 128 MiB. The proof applies separately to SCB-256 and SCB-512 because both profiles use this loop and their respective 136-byte and 72-byte rate blocks each supply the first 64 bytes.

The model presumes successful allocation of separate, exclusively owned buffers and the specified table assignments. It excludes allocation failures, unrelated memory operations, physical addresses, timings, cache behavior and memory hardness. Correspondence to the C implementation is a manual review. Compiled-code equivalence is outside the theorem.

## Boundary cases

These are consequences of the universal result. No additional test jobs were needed.

| Case | Consequence |
|---|---|
| SCB-256, 32-byte seed, m = 1, c = 1 | There are 4 lanes and 16,384 copies. Steps 0, 1, 3 and 4 visit lines 0, 4096, 12,288 and 1. |
| First row transition at m = 1 | Line 1 maps back to step 4. The 256 KiB forward stride within a row does not extend across the row boundary. |
| SCB-512, 64-byte seed, m = 128, c = 1000 | Each pass has 512 lanes and 2,097,152 copies. The final line starts at byte 134,217,664 and ends at byte 134,217,727 inclusive. |
| Two passes at m = 1, independently filled tables, all-zero versus all-FF payloads | Both traces contain two identical sequences of 16,384 relative write events. |

## Review and retention

The index assignment follows the [specification, sections 3.2–3.3](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/scb_specification.pdf) and the [formal paper, section 2.3, Remark 1](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/scb_formal.pdf). The [independent reference](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/SCB/References/reference.py#L27-L39) uses the quotient and remainder directly. The [existing cost model](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/SCB/Design/cost_model.py) uses the same rectangle. The register fixes the index formula. No fixed stride across row boundaries or hardware cache outcome is assumed.

A second internal Codex reviewer checked the theorem, domain and source mapping against the [frozen objective](../../../../../Common/Toolchain/Lean4/objectives.json). [ScatterBase](ScatterBase.lean) reuses the exact schedule definitions and five arithmetic lemmas from [SCB.lean](../SCB.lean). The [workflow](https://github.com/QRCS-CORP/QSC/blob/86ed8b5ab9679262dd5920e48b2beddb805ab98d/.github/workflows/assurance-qsa-lean-02-scatter.yml) checked only the SCB-02 export and its import closure. Earlier qualification controls, SCB-01, QMAC, native tests and the cost model were not rerun.

One GitHub-hosted Ubuntu 24.04 x86-64 job succeeded on attempt 1. The runner verified the Lean 4.37.0 release, the qualified workspace revision and all 12 package pins. The seven modules use Lean's bundled standard library. No external package build or Mathlib cache was needed. The [review](Results/evidence-review.json) checks the full proposition, all 9 [registered inputs](plan.json), the allowed axioms (Classical.choice, Quot.sound, propext), all 26 ZIP members and 25 internal checksums. The [claim record](../claims.json) binds the theorem to the source, model and archive digests.

**Original archive SHA-256**

`72e365086e84aa07a7f8d6aeaf1b3b289884057c9124cb53a00f730126436b12`

Verify the component and the retained artifact from a Linux checkout without running Lean.

```bash
set -euo pipefail
cd Assurance/Components/SCB/Design/Lean4
sha256sum -c SHA256SUMS
work=$(mktemp -d)
unzip -q Scatter/Results/QSA-LEAN-02_SCB-02_18299223693.zip -d "$work"
(cd "$work" && sha256sum -c SHA256SUMS)
```
