# QSA-01B: SHAKE scalar qualification

## Scope

GCC 14.2.0 Linux x86-64 scalar, source revision `9f152147ba5cec62b443753dad9df3e1886da880`. SHAKE128 and SHAKE256 follow FIPS 202; SHAKE512 is the QRCS 72-byte-rate extension with the SHAKE domain suffix. The unchanged Keccak permutation, lifecycle contracts and scalar translation-unit static-analysis evidence are inherited from QSA-01A at the same source baseline. The SHAKE-specific operation paths receive separate qualification.

## Functional register

Each profile has six individually named tests:

| Profile | One-shot | Block continuation | Fragmented incremental | Full incremental | Scalar x4 | Scalar x8 |
|---|---|---|---|---|---|---|
| SHAKE128 | 001 | 002 | 003 | 004 | 005 | 006 |
| SHAKE256 | 007 | 008 | 009 | 010 | 011 | 012 |
| SHAKE512 | 013 | 014 | 015 | 016 | 017 | 018 |

IDs are QSC-SHAKE-FUNC-NNN. The reference uses the independent lane-indexed permutation from SHA3/References/generate.py, with SHAKE128 and SHAKE256 independently cross-checked against Python hashlib. Input lengths cover byte/lane, rate, 256-byte optimization and multi-rate boundaries; output lengths cover zero, partial, exact and multiple rate blocks. Distinct lane inputs verify x4 and x8 scalar fallback routing. For each profile the matrix has 14 input lengths and 11 output lengths; block continuation has 14 cases. The five matrix groups and block group yield 784 operation cases per profile, 2,352 across all three profiles per build. Each x4/x8 invocation checks every selected output lane. Empty outputs are checked for unchanged sentinel bytes.

## Execution

The branch workflow uses the common functional and analysis runners. Release and ASan/UBSan/LSan configurations execute all 18 groups. Coverage and disassembly cover the fourteen SHAKE-specific public functions and incremental sponge operations. Accelerated backends are separate future profiles.

The next qualification stage addresses operation-specific timing and formal contracts. The shared permutation proof and timing records are not duplicated.

Reference: [FIPS 202](https://doi.org/10.6028/NIST.FIPS.202).
