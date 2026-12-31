# CSX-01 · Scalar mixing core and output layout

**Checked exact · 2026-12-31 Eastern · QSA-LEAN-04 · QRCS-LEAN-1.0**

[Theorem](CoreInverse.lean) · [Type check](Verify.lean) · [Plan](plan.json) · [Measured commit](https://github.com/QRCS-CORP/QSC/commit/ef66b4b80c741509afe6256fb6ff4d4009d2beec) · [Run 53005697123](https://github.com/QRCS-CORP/QSC/actions/runs/53005697123) · [Job 164122712185](https://github.com/QRCS-CORP/QSC/actions/runs/53005697123/job/164122712185) · [Review](Results/evidence-review.json) · [Retained artifact](Results/QSA-LEAN-04_CSX-01_18347151514.zip)

For every 1024-bit state s, Lean proves that applying the explicit inverse after the scalar mixing core recovers s and applying the mixing core after its inverse also recovers s. The theorem has no cryptographic assumptions. The feed-forward function and its bytes have a separate specification.

| Authenticated profile | Mixing rounds | Double rounds | Scalar writes per block before feed-forward | Output bytes |
|---|---:|---:|---:|---:|
| CSX-512/20 | 20 | 10 | 640 | 128 |
| CSX-512/40 | 40 | 20 | 1,280 | 128 |

## How the proof works

1. [Word operations](CsxMix.lean) use 64-bit vectors. Subtraction undoes modular addition. A right rotation followed by XOR with the unchanged source undoes a rotated XOR. Each operation has both inverse identities. The supporting definitions match the core excerpt of the [original analysis](../CSX.lean).
2. [The scalar interpreter](CsxScalar.lean) reads each destination and source before updating the destination. It models the two shifts and OR in the source rotation. It proves both inverse orders for any sequence in which lanes are distinct at each write and all rotation amounts are between 1 and 63.
3. [The schedule](CsxSchedule.lean) lists the 64 writes of one pass in order. Lean checks their lane and shift conditions, identifies the four column and four diagonal groups, and proves equality with the ordered quarter-round model. The reverse interpreter visits the assignments in reverse order. The two individual rounds and their composition satisfy both inverse identities.
4. [The profile loop](CsxProfile.lean) starts with the selected round count, consumes two rounds per pass and finishes at zero. The proof covers every even initial count with sufficient iteration budget. The registered statement specializes both inverse identities explicitly at 20 and 40 rounds.
5. [Feed-forward](CsxOutput.lean) adds lane i of the original state to lane i of the mixed state modulo 2^64. [Serialization](CsxBytes.lean) concatenates the sixteen little-endian stores. Byte 8i + b is the base-256 digit at position b of the sum, counting from the least significant digit. Each offset from 0 through 127 names exactly one lane and digit. Reading an eight-byte encoding recovers the original word.

## Boundary cases

Lean checks modular wrap from the largest 64-bit word to zero, rotations by 1 and 63 across the high-bit boundary, and increasing byte order for the word `0x0706050403020100`. For either profile, an original nonzero word changes that lane at feed-forward. The theorem includes a witness distinguishing the two output stages. This establishes neither invertibility nor pseudorandomness of the post-addition function.

## Source correspondence

The [frozen source](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L10-L17) selects 20 rounds by default and 40 with the extended setting. The runner checks the [rotation expression](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L52-L55), the 16 initial loads, 64 ordered assignments, decrement by two and 16 feed-forward stores in [csx_permute_p1024c](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L67-L183). It checks the [little-endian conversion](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/intutils.c#L738-L750) and expands the [reference tuples](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/CSX/References/reference.py#L77-L107) into the same assignment list. The review records the complete list and independently matches it to the source. This is a structural comparison with pinned files. Compiled C, machine instructions and SIMD paths require separate evidence.

The [source reconciliation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/CSX/Design/RECONCILIATION.md) records how the [historical specification](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/csx_specification.pdf) and [formal paper](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/csx_formal.pdf) relate to the current profiles. The original [design checks](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/CSX/Design/Proofs/model.py), source, qualification records and research papers remain unchanged. The historical design and binary dispositions keep their previous scope.

## Execution and retention

One public GitHub-hosted Ubuntu 24.04 job built eight Lean modules with warnings treated as errors. It used Lean 4.37.0 and bundled Std. The runner verified the compiler digest, workspace revision and 12 dependency lock entries. The [shared qualification](https://github.com/QRCS-CORP/QSC/actions/runs/52838402273) supplied the existing control results. No qualification controls, earlier proof exports, prior standalone preflight, native vectors or historical trials ran.

The separate type check accepted all 22 clauses of `QRCS.CSX.coreInverse` as one frozen objective. The transitive logical dependencies were `propext`, `Classical.choice` and `Quot.sound`. The review matched all 10 registered file inputs, the run and job records, profiles, source pins, command log, checksums and [GitHub artifact](https://github.com/QRCS-CORP/QSC/actions/runs/53005697123/artifacts/18347151514). Its 28 entries include 27 individually verified files and their checksum manifest. The retained ZIP preserves the original bytes.

**Artifact SHA-256** `425a5b0775d1e8d247dfc6e963efcacda7aecc57096c1e8ab3bd6421fda9a0e4`

Codex conducted the internal proof and evidence review. A second internal reviewer examined the statement, source mapping, profile coverage and witnesses. The [claim record](../claims.json) keeps the remaining five CSX objectives open. This result gives no key derivation, authentication, side-channel, security-level or certification claim.
