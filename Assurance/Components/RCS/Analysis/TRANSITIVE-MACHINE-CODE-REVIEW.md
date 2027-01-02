# RCS retained-release transitive machine-code review

The review below concerns selected compiled paths and their dependencies. The result for a particular executable belongs to its recorded build.

[Implementation results](../../../../Assurance-Reports/Components/RCS.md) · [Model evidence](../../../../Assurance-Reports/Lean4/RCS.md) · [Original document](https://github.com/QRCS-CORP/QSC/blob/6d9730a3d47d14160602e0859dba90ae35f0c2db/Assurance/Components/RCS/Analysis/TRANSITIVE-MACHINE-CODE-REVIEW.md)

**Disposition: expanded binary provenance, direct-call inventory and leaf semantic assessment; full transitive noninterference remains open.** Source baseline `6b9f223b84b0614557d4051892786a0fcdbaa914`. Original qualification source and commands, controls and binary identities remain unchanged. The new records are for author review; this is a review of existing compiled evidence, not a rerun of the qualification workloads.

## Executed reconciliation

`transitive_inventory.py` verified the GitHub archive digests from the original and supplemental registers and the SHA-256 of each of 26 original release binaries against its exact raw result record. For the 24 GNU/Linux ELF builds (x86-64 and AArch64), it checked all recognized raw instruction-byte rows in the retained GNU disassembly against executable ELF load segments: 116,321 rows and 486,840 bytes matched. For the two original MSVC release builds, LLVM objdump 17.0 decoded the original PE executables, using the supplemental link maps only after the following byte correspondence checks. No instrumented COFF object was used as a substitute for the optimized release executable.

| Original artifact | Mapped supplemental artifact | Executable `.text` virtual size | Different bytes in `.text` | RCS/dependency map intervals with identical bytes |
|---:|---:|---:|---:|---:|
| 16560038427 | 16635879826 | 133600 | 17 | 46/46 |
| 16560471294 | 16636058868 | 133600 | 17 | 46/46 |

Each interval runs from a mapped function symbol to the next mapped code symbol; some include alignment padding or aliases. The exact original and mapped binary digests differ. The matched code intervals support symbol reconciliation at their actual virtual addresses, but do not imply whole-executable identity, equivalence of every referenced constant or runtime function, or identical link-time data. This is a substantial improvement over the prior MSVC evidence gap.

`transitive-inventory.json` records the six public RCS API roots per configuration, compiler version, exact release command, source/assurance revisions, binary/archive/disassembly digests, named direct control-transfer reachability and the leaf-variant hashes. `leaf-variants.json` retains the normalized comparison and erasure instruction forms for review. The graph is a conservative symbol-oriented direct-transfer inventory, not a fully recovered CFG or a binary taint proof. Inlined code belongs to its containing function. Instruction rows are a parser metric, not a unique-instruction proof count.

## Direct-transfer results

The traversal records 806 named function instances across 24 ELF profiles and 106 across two PE profiles, 912 total instances with repeated functions counted per profile. The ELF graph has no unresolved transfers in the parsed reachable bodies, with `memcpy`, `memset` and `__stack_chk_fail` PLT boundaries where applicable. The PE graph includes runtime helpers and reports 16 unresolved indirect transfers per original profile, in memory routine dispatch and security-failure/context-reporting code. These are runtime boundaries, not an observed secret-dependent branch. The inventory does not establish that every executable target or all exception/indirect paths are recovered. Runtime memory implementations, exact dispatch paths, referenced data and compiler-specific inlining remain part of the transitive assessment.

## New leaf semantic assessment

Eight normalized `qsc_intutils_verify` variants and five `qsc_memutils_secure_erase` variants were inspected, covering all 26 original release profiles. Review of the complete normalized leaf bodies, using the calling convention and function argument contract, supports the following conclusions:

- Comparison: byte/vector XOR and OR reduction, not early return on mismatching contents. In the recorded GCC scalar/x86 and ARM loops, Clang scalar/SIMD/ARM loops and MSVC SSE/scalar form, branch decisions and address progression are driven by public length/index/pointer values. The reduction accumulates the full comparison and returns the result. The subsequent public accept/reject decision is the intended declassification. This is architectural control-flow/address analysis of the examined leaf bodies, not a timing guarantee for every hardware implementation.
- Secure erasure: retained zero stores with pointer/length-dependent control flow, including the MSVC `rep stosb` form. The implementation did not optimize away the standalone erase leaf. This conclusion does not establish that every sensitive compiler spill or register is erased, nor that every call site has the correct buffer extent.

The prior recorded semantic checks of 96 Linux authentication decisions and eight scalar S-box leaf bodies, statistical Dudect controls and targets, selected BINSEC relational verification and CBMC bounded contracts remain relevant and separate evidence. No new BINSEC or CBMC result is asserted in this review.

## Acceptance and remaining semantic work

The direct call inventory establishes traceability for the original release binaries. The comparison and erasure leaf findings are positive. To claim complete transitive machine-code noninterference, the remaining internal bodies and inlined operations must be assessed with sound interprocedural tracking of secret data, public lengths/pointers/nonce values, tag-result declassification, and public configuration. Particular coverage areas are the complete scalar and accelerated counter/round paths, cSHAKE/KMAC/Keccak absorption and permutation, all integer and memory helpers and runtime dispatch, and compiler spills and sensitive-state erasure. External memory implementations and variable-latency/microarchitectural assumptions must have a justified contract or supporting evidence. The direct-call scan does not discharge those obligations. No evidence of secret-dependent tag-comparison or erasure-leaf control flow was identified in the inspected bodies; no complete-program constant-time theorem is claimed.
