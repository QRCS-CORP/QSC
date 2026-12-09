# QSA-01C.2: cSHAKE timing and formal verification

Source: `9f152147ba5cec62b443753dad9df3e1886da880`. GCC scalar, Linux x86-64. Inherited Keccak permutation and lifecycle evidence is retained at the identical source baseline. cSHAKE-specific operations use the qualified shared runners and initialized ABI model.

| Target | Message bytes | Name bytes | Custom bytes | Update bytes | Output bytes |
|---|---:|---:|---:|---:|---:|
| cSHAKE128 customized short | 32 | 5 | 11 | 0 | 32 |
| cSHAKE256 customized short | 32 | 5 | 11 | 0 | 32 |
| cSHAKE512 customized short | 32 | 5 | 11 | 0 | 32 |
| cSHAKE256 multi-block with exact bytepad prefix | 257 | 32 | 96 | 0 | 273 |
| cSHAKE256 exact-rate customization prefix | 0 | 32 | 96 | 0 | 0 |
| cSHAKE256 direct-state full-plus-partial update | 17 | 5 | 11 | 137 | 272 |

IDs QSC-CSHAKE-TIMING-001 through 006, QSC-CSHAKE-CBMC-001 through 006 and QSC-CSHAKE-CT-001 through 006 correspond to these rows. Positive and negative qualification controls precede each campaign. Name and customization lengths are public, as are all other lengths; contents of all selected fields are varied or symbolic. The exact-rate prefix uses left_encode(rate), two encoded string lengths, 32-byte name and 96-byte customization, totaling 136 bytes. The prefix-only target observes the resulting state; the direct-state update target is the documented QSC operation, not incremental SP 800-185 message absorption.

Dudect retains paired class/timing samples and uses the pinned revision and threshold 10 with the established one-million post-warmup measurement budget. CBMC uses exact buffers, bound 520 and unwinding assertions; the prefix asserts cleared buffer and position, the update asserts state-position invariants. BINSEC uses the corrected native dispatch and TLS model, actual instructions, shared public stack guard and Bitwuzla solver. The verification executable is distinct from the retained functional and timing executables. Two independent target workers, live progress, per-target records and selected reruns are enabled; verification status is accepted only from complete exploration of the selected fixed-length entries.

The primary functional campaign passed 18,228 case executions across release and sanitizer builds. Selected functions: 8/8; line coverage: 132/132; raw branch coverage: 119/174. See [coverage disposition](Evidence/coverage-disposition.json) and [retained primary evidence](https://github.com/QRCS-CORP/QSC/actions/runs/48238516033/artifacts/16252837627).
