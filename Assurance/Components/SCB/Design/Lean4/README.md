# SCB · Lean 4 design analysis

**QSA-LEAN-02 · QRCS-LEAN-1.0 · 30 December 2026**

**SCB-01 and SCB-02 checked exact for both profiles.** The [state proof](State/README.md) covers named initialization and key updates. The [scatter proof](Scatter/README.md) covers the index permutation, its inverse, write bounds and the role of public costs in the write schedule.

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

| Measured quantity in the mathematical model | Formula | At m = 128 |
|---|---:|---:|
| Peak explicit heap, 32-bit index | 1,114,112m bytes | 136 MiB |
| Peak explicit heap, 64-bit index | 1,179,648m bytes | 144 MiB |
| Position and index bytes per fill | 16L | 32 MiB |
| Full workspace absorbed per fill | 4mB | 64 GiB |

For c = 1000 and m = 128 the full-buffer contribution alone is 62.5 TiB. This is cumulative logical SHA3 input. It excludes the per-iteration key and index fields, allocator overhead, stack, bus traffic and elapsed time.

**Lean correspondence.** `countedAbsorptions` follows the source branch at every line. `fullBufferBytes`, `indexTranscriptBytes` and `liveBuffers` capture the formulas. For `QRCS.SCB.costAccounting`, use the checked SCB-02 schedule to connect allocation and free events to the peak, prove the two LE64 fields are present at each step, and check both pointer-width instances of the intended type.

## SCB-04 · Generation and allocation failure

A successful `qsc_scb_generate` starts with one zeroed buffer. Each iteration starts the hash with the current cache key. Each line copies the first 64 bytes of the next rate-sized SHAKE block, absorbs the two LE64 fields and, after every 4096th write, absorbs the current entire buffer. The buffer persists between iterations. SHA3 finalization commits a new key only after a successful fill. Output uses SHAKE on the last committed key and copies exactly the requested positive length, truncating only the final rate block.

The state invariant after j successful fills is the j-fold key and workspace transition with the caller's output unchanged. Failure to allocate the initial buffer leaves the old key. Failure to allocate the next table preserves the j committed updates and leaves output unchanged. At c = 2, exercise table failure before the first fill and after the first successful fill. For each profile consider output lengths 1, rate, and rate + 1. These are witness cases for the model, without new native test jobs.

**Remaining work.** Establish `QRCS.SCB.generation` by induction over the line and iteration transitions after SCB-01 through SCB-03. Include the output loop and failure branches under valid caller buffers and exclusive state ownership.

## SCB-05 · Conditional seeded output

Use the [formal paper, sections 2–5](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/scb_formal.pdf) and [specification 1.1a](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/scb_specification.pdf) alongside the implementation. Fix a single profile, public personalization, m, c and positive output length. Sample one uniform secret seed. Compare one successful fresh generation to a uniform string of equal length. Permit a finite number q of classical adaptive primitive queries with explicit byte budgets. Advantage is the absolute difference in acceptance probabilities.

An ideal-model coupling must preserve consistency when a SHAKE input repeats. Track prior oracle queries that coincide with the hidden derivation inputs and coincidences among intermediate keys. Under identical transcripts up to these events, the last fresh SHAKE stream supplies a uniform prefix. Bound the probability of the union of exceptional events with explicit dependence on q, c, key width and oracle encodings. The paper’s single hidden-value estimate does not by itself establish that joint bound.

**Remaining work.** After SCB-04, formalize both games, show the coupling and derive a quantitative bound with an informative witness. Register `QRCS.SCB.seededOutput` as conditional only after that reduction is checked. The scope excludes low-entropy inputs, arbitrary updates, state exposure, quantum queries, memory hardness and entropy creation.

## Supporting proof record

Lean 4.37.0 accepted 9 supporting lemmas in local preflight with warnings treated as errors. The [axiom log](preflight.log) and [scope record](claims.json) identify every declaration and the module digest. The [QSA-LEAN-02 analysis source](SCB.lean) is self-contained with the Lean distribution.

The [shared hosted qualification](../../../../Common/Toolchain/Lean4/Results/README.md) checked seven toolchain controls. The [frozen register](../../../../Common/Toolchain/Lean4/objectives.json) fixes five SCB objectives. The [live record](claims.json) credits SCB-01 and SCB-02. SCB-03 through SCB-05 remain scheduled separately. This analysis addresses the mathematical design.
