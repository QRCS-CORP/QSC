# QSA-01B: SHAKE timing and formal verification

The operation-specific campaign extends the qualified Keccak foundation on the identical QSC source baseline. GCC 14.2.0 scalar, Linux x86-64.

| Target | Public input bytes | Public output bytes |
|---|---:|---:|
| SHAKE128 short | 32 | 32 |
| SHAKE128 long | 257 | 337 |
| SHAKE256 short | 32 | 32 |
| SHAKE256 long | 257 | 273 |
| SHAKE512 short | 32 | 32 |
| SHAKE512 long | 257 | 145 |
| SHAKE256 fragmented | 17 (7 + 10) | 137 (7 + 130) |

IDs QSC-SHAKE-TIMING-001 through 007, QSC-SHAKE-CBMC-001 through 007 and QSC-SHAKE-CT-001 through 007 correspond to the ordered rows. Each engine includes qualified positive and negative controls. Dudect uses the same pinned revision, class generation, threshold 10 and one million post-warm-up measurement budget as QSA-01A. CBMC verifies exact buffer bounds, pointer and arithmetic checks, with unwinding assertions and bound 520; fragmented operation additionally asserts public state-position transitions. BINSEC uses a dedicated statically linked GCC executable, fixed public lengths and addresses, and a symbolic secret input. Its exploration budget is 300,000 instructions and 600 seconds per target. Native Bitwuzla 1.0.6 is the selected solver. Static libc dispatch slots and public x86 runtime scalars are captured from the native executable after runtime initialization, using a restricted public CPU-feature profile; the captured values initialize the symbolic execution model. The actual selected runtime instructions execute in the model without substitute implementations. The x86-64 ABI initialization includes a concrete synthetic TLS base disjoint from executable and stack memory, the same public stack guard for both executions, and a clear direction flag. Compiler-generated stack-protector checks remain enabled and are executed in the relational analysis.

The retained functional analysis executable is independently checked against its recorded hash and disassembled, including identified compiler clones and available internal helpers. The distinct timing and formal executable identities are retained separately. SIMD backend and broader length-domain formal qualification follow additional profiles. See the structured timing and formal registers for test identities and tool versions.
