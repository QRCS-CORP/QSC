# SCB · Lean 4 design analysis

**QSA-LEAN-02 · QRCS-LEAN-1.0 · 30 December 2026**

**All five SCB objectives are checked for SCB-256 and SCB-512.** The [state](State/README.md), [scatter](Scatter/README.md), [cost](Cost/README.md) and [generation](Generation/README.md) results are exact. The [seeded-output bound](Seeded/README.md) is conditional on the declared ideal model.

## Source and evidence

The model follows John G. Underhill’s [SCB implementation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c), [public contract](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.h) and [Keccak helper implementation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c). The frozen QSC source revision is `58fcb80c538a777565c114372eb74ced3dc500fe`. The SHA-256 of the common objectives register is `3edbfd4ace076dfbf402995621bdaaec4452b2bf6cb6d34dfc2e6bc0ac8b28d2`.

The [historical QSA-05B run](https://github.com/QRCS-CORP/QSC/actions/runs/49195386038) recorded 30 successful jobs, 104 named group passes, one CBMC target, two BINSEC targets and 20 timing profiles. Ten timing profiles used reduced samples. The [cost model](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/SCB/Design/cost_model.py) covers both index widths at all 128 memory settings. The inventory matches SCB’s two file identities to the earlier qualification revision `8d2ed568276a8009cf4bea8181640ee149c71a46`. These are retained records. Native equivalence, complete workspace analysis and SCB design acceptance remain separate.

## SCB-01 · State encoding

The state stores the cache key, key length, sponge rate and public costs. The two admissible seed sizes determine all three width choices.

| Profile | Seed and cache key | Rate | Initial squeeze prefix | Bytes copied per fill block |
|---|---:|---:|---:|---:|
| SCB-256 | 32 bytes | 136 bytes | 32 bytes | 64 |
| SCB-512 | 64 bytes | 72 bytes | 64 bytes | 64 |

In `qsc_scb_initialize`, the cSHAKE name is exactly the eight bytes `53 43 42 20 76 31 2e 64` (“SCB v1.d”), without a terminating zero. Customization is the supplied information string, possibly empty. Its byte length must fit the bit-length conversion. Initialization takes the designated prefix of the first output block. The 72-byte XOF rate uses the QSC extension. An update hashes the current key followed by the positive-length seed with SHA3 at the selected rate. Initialization, fill, update and final expansion have distinct functions in the model. Fill and final expansion both consume SHAKE streams, with the empty-name and empty-customization path used for fill.

The [registered theorem](State/StateEncoding.lean) proves the two width choices, the cSHAKE and SHA3 byte sequences, the first output prefix and preservation of the live state. It covers both 32-bit and 64-bit length guards. The [review and retained archive](State/README.md) bind this result to the measured source and exact type.

## SCB-02 · Scatter bijection

For memory cost m in 1–128 MiB let B = 1,048,576m bytes, L = B/64 lines and k = 4m lanes. The nested loops in `scb_scatter_index_dynamic` place row r and lane j at table index kr + j with value r + 4096j. Thus the linear traversal is

- Forward map f(i) = ⌊i/k⌋ + 4096(i mod k).
- Inverse g(t) = ⌊t/4096⌋ + k(t mod 4096).

Euclidean division gives 0 ≤ r < 4096 and 0 ≤ j < k. Reading the destination quotient and remainder recovers j and r respectively. Both maps preserve the interval [0,L), and both compositions recover their input. Every offset 64f(i) + b with 0 ≤ b < 64 is below B. Only public m and i determine the modeled address. This property makes no timing assertion about a compiled backend.

The [registered theorem](Scatter/ScatterBijection.lean) proves that each index slot has one writer and every workspace byte belongs to exactly one 64-byte copy per successful fill. For the same public costs, the ordered table slots, relative write offsets and widths agree across any two payload streams. The [review and retained archive](Scatter/README.md) include both size_t widths, the first row transition and the last possible byte.

## SCB-03 · Cost accounting

The index table exists during each fill while the generation buffer remains live. For a successful generation with c iterations, 1 ≤ c ≤ 1000, the two explicit live allocations peak at B + Lw bytes where w is the index width in bytes. Each copied line contributes two LE64 fields, the loop position and the scatter index. The condition after each copy counts exactly ⌊n/4096⌋ full workspace absorptions in the first n lines. At n = L this gives 4m per fill.

| Proved quantity | Formula | At m = 128 |
|---|---:|---:|
| Peak explicit heap, 32-bit index | 1,114,112m bytes | 136 MiB |
| Peak explicit heap, 64-bit index | 1,179,648m bytes | 144 MiB |
| Position and index bytes per fill | 16L | 32 MiB |
| Full workspace absorbed per fill | 4mB | 64 GiB |

For c = 1000 and m = 128 the full-buffer contribution alone is 62.5 TiB. This is cumulative logical SHA3 input. It excludes the per-iteration key and index fields, allocator overhead, stack, bus traffic and elapsed time.

The [registered theorem](Cost/CostAccounting.lean) follows the lifetime of both allocations, relates each LE64 pair to the corresponding SCB-02 copy, and sums the workspace updates over the complete generation. The [review and retained archive](Cost/README.md) cover both size_t widths, the checkpoint boundary and the maximum costs.

## SCB-04 · Generation and allocation failure

A successful `qsc_scb_generate` starts with one zeroed buffer. Each iteration starts the hash with the current cache key. Each line copies the first 64 bytes of the next rate-sized SHAKE block, absorbs the two LE64 fields and, after every 4096th write, absorbs the current entire buffer. The buffer persists between iterations. SHA3 finalization commits a new key only after a successful fill. Output uses SHAKE on the last committed key and copies exactly the requested positive length, truncating only the final rate block.

The [registered theorem](Generation/Generation.lean) proves exactly which key updates survive each allocation failure. A failed workspace request leaves the initial context intact. If the table request fails after j completed fills, the context retains those j updates. Both failures preserve the entire caller buffer. On success the loop writes the requested prefix of the final SHAKE stream and preserves any extra caller bytes. The [review and retained evidence](Generation/README.md) cover the boundary cases and source correspondence.

## SCB-05 · Conditional seeded output

[QRCS.SCB.seededOutput](Seeded/SeededOutput.lean) compares one successful fresh generation from an independent uniform seed with an independent uniform string of the same positive length. The public data are fixed. The classical observer can make up to q adaptive calls within a finite byte budget. Named cSHAKE, SHA3 and SHAKE use ideal functions at their encoded inputs. All SHAKE requests at one input read the same stream, including requests with different output lengths.

With c passes and w **key bytes**, put k = c + 2. The absolute difference of acceptance probabilities is at most **min(1, (kq + k(k − 1)/2) / 2^(8w))**. The count covers the seed, the initial derived key and all c pass keys. The [experiment and proof](Seeded/README.md) explain the extra terms relative to the paper’s single-value estimate. The result makes no claim about concrete Keccak, exposed state, updates, low-entropy seeds or memory hardness.

## Supporting proof record

Lean 4.37.0 accepted 9 supporting lemmas in local preflight with warnings treated as errors. The [axiom log](preflight.log) and [scope record](claims.json) identify every declaration and the module digest. The [QSA-LEAN-02 analysis source](SCB.lean) is self-contained with the Lean distribution.

The [shared hosted qualification](../../../../Common/Toolchain/Lean4/Results/README.md) checked seven toolchain controls. The [frozen register](../../../../Common/Toolchain/Lean4/objectives.json) fixes five SCB objectives. The [live record](claims.json) records four checked exact objectives and one checked conditional objective for both profiles. This analysis addresses the mathematical design.
