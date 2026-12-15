# QSA-13A technical assessment

The tested foundation contracts have positive implementation evidence at the identified source and configuration. Acceptance is limited to the measured and verified properties.

## Findings

- The five retained GCC/Clang optimized Linux object-disassembly archives contain the examined comparison, verification, selection and erasure symbols. Explicit zero-byte stores remain in secure_erase in all five. This establishes store presence only, not universal compiler-resistant erasure or constant-time behaviour.
- ASan/UBSan/LSan covered baseline only; AVX/AVX2/AVX512 were native functional jobs.
- Shared compilation diagnostic: testutils.c:280 ignores fgets return value in the existing interactive helper. Not exercised by the noninteractive driver; review separately without modifying protected tests.

## Remaining acceptance obligations

- Remaining public API applicability and coverage gaps; no blanket constant-time, all-width or full-ISA formal claim.

[Initial review](collective-review.json) | [Supplemental review](supplemental-review.json) | [Primary evidence](../Results/README.md)
