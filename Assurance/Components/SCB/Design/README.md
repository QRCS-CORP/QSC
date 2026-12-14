# SCB design analysis preparation

QSA-05B / source baseline `8d2ed568276a8009cf4bea8181640ee149c71a46` / evidence status: preparation, not accepted qualification.

## Source-derived construction

SCB is the SHAKE Cost Based Key Derivation Function with deterministic stateful generation. The source defines the fixed domain name `SCB v1.d`, seed lengths 32 and 64 bytes, Keccak rates 136 and 72 bytes, and public CPU and memory bounds of 1–1000 and 1–128 MiB. The initial cache key is the corresponding cSHAKE output with optional personalization. For each configured CPU iteration, the implementation incorporates the current key, fills a memory workspace in a fixed public scatter order using one 64-byte prefix per Keccak squeeze block, absorbs public iteration/index encodings, and incorporates the complete workspace at 256 KiB intervals. SHA3 finalization replaces the cache key; output is squeezed from the resulting key. Update hashes the existing key and caller-provided seed. The 512-bit-capacity/1024-bit-capacity XOF profiles require separate interpretation; the latter is a QRCS extension of the standard SHAKE/cSHAKE parameter set, not a FIPS 202 standardized SHAKE variant.

## Public cost model

Let `m` denote configured memory cost in MiB and `c` denote CPU iterations. With B = m × 2^20 bytes and L = B/64 cache lines, the public schedule has 4m lanes of 4096 lines. Its mapping `(row, lane) -> row + lane × 4096` is a bijection over the L cache lines. The cache buffer is initialized once per generation and persists across CPU iterations. The public index table is allocated and freed per iteration. These observations are specific to the inspected source.

| Quantity | Source-derived expression |
|---|---|
| Explicit live workspace | B |
| Live index allocation | L × sizeof(size_t) |
| Peak simultaneous explicit heap | B + L × sizeof(size_t) |
| Full workspace hash input, per CPU iteration | B × 4m |
| Public iteration/index encoding bytes, per CPU iteration | 16L |
| Cache key input, per CPU iteration | 32 or 64 bytes |
| Configured total full-workspace hash input | c × B × 4m |

On a 64-bit target this is 1.125 MiB explicit heap at m=1 and 144 MiB at m=128, excluding allocator overhead, stack, output and libraries. At m=128, c=1000 the full-workspace hash-input expression is 62.5 TiB. This is a derived data-volume count, not measured memory bus traffic, a performance estimate, or a lower bound on attacker work. `cost_model.py` prepares reproducible arithmetic for all public memory values at both size_t widths. The allocation harness observes bounded native allocation totals and cleanup; the performance harness measures wall time at 1–2 MiB, 1–2 CPU iterations. Maximum costs are only checked at initialization in this campaign.

## Security objectives and review obligations

The design review must reconcile the approved SCB specification and formal analysis with the exact source revision before making claims about resistance to time/memory tradeoffs, password-guessing economics, state compromise, or generator security. The public scatter schedule is not itself a proof of memory hardness. The use of a deterministic seeded construction supplies no entropy on its own. The output of generation depends on the derived state; an update is a deterministic transformation of existing state and supplied seed. Distinguish output preservation on allocation failure from state rollback: the source performs completed iteration key updates before later allocation failure, so a late failure is not documented as transactional rollback. This is a lifecycle observation to reconcile, not a demonstrated security defect.

The independent oracle expresses the same construction in terms of PyCryptodome's version-pinned generic cSHAKE core and Python hashlib SHA3. Its standard SHAKE256 cross-check and the two frozen QSC SCB known-answer vectors are required gates, not previously executed results. The 1024-bit-capacity cSHAKE mode is checked separately with the generic core, not claimed as standard cSHAKE512 conformance. The internal PyCryptodome class is intentionally version pinned and is not treated as a stable public API. Its implementation source is https://github.com/Legrandin/pycryptodome/blob/v3.23.0/lib/Crypto/Hash/cSHAKE128.py.

Dependency gates: reconcile QSA-01 Keccak/SHA3/SHAKE/cSHAKE and QSA-13A memory/integer evidence at matching source and compiler configurations. No inherited claim is accepted solely because another campaign has completed. Fixed-length initialization/update relational checks and disposed-context CBMC contracts cannot establish full generator semantics. Full memory-workspace relational verification and expanded C-model contracts remain open. Approved design documents and quantitative security claims require separate final reconciliation under QRCS-FAPS.
