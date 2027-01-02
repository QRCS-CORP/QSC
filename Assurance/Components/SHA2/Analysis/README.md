# SHA-2 family analytical review | QSA-02

SHA-2 computes a fixed-length digest. The tests examined lengths at which padding or an extra input block changes the work needed to finish the message. The 39 jobs also contain HMAC, HKDF and PBMAC1 work. Each component report identifies the part relevant to its own interface.

[Read the SHA2 assessment](../../../../Assurance-Reports/Components/SHA2.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L353)

[Component report](../README.md) · [Results](../Results/README.md) · [Binary inventory](release-inventory.json) · [Source identity](source-identity.json)

## Release identity and semantic review

All 17 retained release and sanitizer identities match the execution records. Independent ELF/PE address-to-file reconciliation matches 268,961 recognized disassembly instruction rows and 1,092,326 bytes with zero mismatches. The inventory preserves both executable hashes, disassembly hashes, symbol regions and the comparison/erasure instruction rows.

The inspected comparison and erasure leaves total 1,512 recognized rows (including alignment rows). The scalar comparison bodies accumulate byte differences over the public length. SIMD forms use fixed-size loads, lane comparison or XOR, reduction and scalar tails controlled by public lengths. Conditional selections and final equality materialize the result without a mismatch-position early return in the inspected leaves. The GCC scalar and ARM erasure bodies retain zero-byte stores; Clang x86 retains unrolled byte stores with a public remainder; MSVC retains a zeroing REP STOS byte loop. These findings are limited to the named retained leaf bodies, with valid buffers, public extent and fixed address assumptions. They are not a complete proof of all call paths, memory residency, compiler variants or microarchitectural instruction latency. The broader QSA-13A utility qualification remains separate.

SHA-256 and SHA-512 use fixed schedules and public length-controlled processing; the HMAC and derivation compositions use public key lengths, output lengths and iteration counts. Selected scalar BINSEC targets provide additional relational evidence. Accelerated SHA-2 compression paths and keyed interprocedural machine-code semantics are not fully accepted by this leaf review.

## Coverage and static diagnostics

| GCC profile | SHA-2 functions | SHA-2 lines | SHA-2 branch outcomes | PBMAC1 functions | PBMAC1 lines | PBMAC1 branch outcomes |
|---|---:|---:|---:|---:|---:|---:|
| arm-scalar | 42/42 | 1315/1331 | 229/302 | 14/14 | 189/190 | 70/92 |
| arm256 | 42/42 | 1041/1057 | 235/308 | 14/14 | 189/190 | 70/92 |
| arm512 | 42/42 | 716/732 | 241/314 | 14/14 | 189/190 | 70/92 |
| avx2 | 44/44 | 1817/1833 | 238/312 | 14/14 | 189/190 | 70/92 |
| avx2-shani | 45/45 | 1678/1694 | 239/314 | 14/14 | 189/190 | 70/92 |
| avx512 | 44/44 | 1817/1833 | 238/312 | 14/14 | 189/190 | 70/92 |
| scalar | 43/43 | 1326/1342 | 229/302 | 14/14 | 189/190 | 70/92 |
| shani | 44/44 | 1187/1203 | 230/304 | 14/14 | 189/190 | 70/92 |

All compiled instrumented functions executed. The GCC analyzer logs for SHA2 and PBMAC1 are empty in all eight GCC profiles. The same 16 SHA-2 and one PBMAC1 uncovered source lines recur. SHA2 lines 126–127, 1120–1121 and 1344–1345 are finalization full-buffer defensive paths; normal update drains full blocks. Lines 1029–1030 and 1254–1255 cover the SHA-384/512 high-length carry; normal test messages do not reach the 2^61-byte boundary. The short-expand branch paths at lines 2885, 2998 and 3112 are unreachable on a second iteration under the single-block branch condition. Null zero-length IKM replacement paths at 2953, 3067 and 3181 were not exercised by the main reference fixture. PBMAC1 line 222 is cleanup on a rejected update after successful initialization. These dispositions identify coverage limitations, not proof of unreachability for arbitrary state. Targeted high-counter/empty-IKM and documented rejection qualification remains a possible supplemental action.

The eight GCC profiles report roughly 76% of branch outcomes taken. No 100% branch coverage claim is made. See [coverage records](../Results/coverage.json) for exact numerators and denominators.

## Historical ACVTS Demo reconciliation

The November 2026 QSC-ACVP manifest reports successful Demo sample verdicts for three SHA-2, three HMAC, PBKDF and KDA-HKDF targets (22 vector sets). Source comparison and exact historical session links are in [ACVTS reconciliation](acvts-reconciliation.json). These are historical source-pinned records, not new sessions, a PBMAC1 server test or CAVP/CMVP certificates. No unconditional inheritance is asserted.

## Acceptance

Scoped execution evidence is positive. Full accelerated/interprocedural semantic acceptance, unexecuted platform and lifecycle cases, complete historical adapter reconciliation and QSA-13A inheritance remain held. No production code was changed, and no new qualification test was executed during evidence packaging.
