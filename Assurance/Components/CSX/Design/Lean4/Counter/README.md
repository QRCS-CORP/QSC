# CSX-03 · Counter consumption and XOR recovery

**Checked exact · 2026-12-31 Eastern · QSA-LEAN-04 · QRCS-LEAN-1.0**

[Theorem](CounterStream.lean) · [Type check](Verify.lean) · [Plan](plan.json) · [Measured commit](https://github.com/QRCS-CORP/QSC/commit/685a538b04326c70f920d3a479f855ada6ef1fa1) · [Run 53021060616](https://github.com/QRCS-CORP/QSC/actions/runs/53021060616) · [Job 164174164667](https://github.com/QRCS-CORP/QSC/actions/runs/53021060616/job/164174164667) · [Review](Results/evidence-review.json) · [Retained artifact](Results/QSA-LEAN-04_CSX-03_18353326345.zip)

For CSX-512/20 and CSX-512/40, the two peers recover every payload byte when they use the same derived stream, starting cursor, profile and admitted call schedule. Both compute the same consecutive sequence of block counters and finish with the same 128-bit successor and payload total. Their 32-bit or 64-bit size types may differ if both can represent the calls.

## Admission and rejection

For payload length n, incoming block counter v and cumulative byte count T, the [charge](CtrBase.lean) is q = ⌈n / 128⌉. The [guard](CtrGuard.lean) models [csx_transform_valid](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L1068-L1085). Lean proves both directions for admission and rejection.

| Check | Required condition |
|---|---|
| Payload | n > 0 and representable by the host size type |
| Cumulative bytes | T + n < 2^64 − 1, reserving the disposal marker |
| KMAC position at entry | Less than 72 |
| Checkpoint | n + 64 ≤ SIZE_MAX for a finalizing call |
| Counter successor | v + q < 2^128 |

The ordinary transform fixes the checkpoint flag to true. The extended transform uses the caller's flag. A failed arithmetic check leaves the current cursor unchanged and produces no output or block requests. Earlier successful calls retain their effects. The theorem assumes valid pointers and adequate caller buffers. The size limit concerns arithmetic representability. The model takes each KMAC entry position as an observation and covers the XOR step when transformation proceeds. CSX-04 covers tag verification, disposal and plaintext quarantine.

## Counter and stream model

1. [Two-word arithmetic](CtrLimbs.lean) places the low word in state slot 12 and the high word in slot 13. It proves that the scalar zero test, the unsigned comparison for a lane advance and the signed comparison after sign-bit bias implement the required carry. [Batch accounting](CtrSchedule.lean) covers logical widths 2, 4 and 8 followed by a scalar remainder. Only the used lanes and stored successor require representability. Higher unused lanes after the final batch are discarded.
2. [Retained definitions](CtrModel.lean) supply the scalar core, feed-forward output and cipher-key load. The [bridge](CtrBridge.lean) encodes the counter little-endian, proves both counter words and shows that the other 14 words remain fixed. For zero-based byte i within the call, the pad comes from byte i mod 128 of block v + ⌊i / 128⌋.
3. [The pad loop](CtrPad.lean) consumes one block for any remaining nonempty tail. [Call execution](CtrCalls.lean) validates the current request before stepping. [Schedule induction](CtrHistory.lean) and [peer recovery](CtrSchedule.lean) give exact payload lengths, trace, final cursor and XOR recovery for every admitted schedule. No counter repeats inside this trace. The result makes no allocation claim across separate contexts.

## Boundary cases

[Lean witnesses](CtrExamples.lean) cover lengths 0, 1, 127, 128 and 129, both finalization flags, KMAC positions 71 and 72, the reserved total and the exact tag-space boundary on each host. At 2^128 − 2 one 128-byte block is allowed. A 129-byte request fails because its second block would leave an unrepresentable successor.

The matching schedule below starts at 2^64 − 1. The first call carries into the high word. Both profiles finish at 2^64 + 4 after 385 payload bytes and five blocks.

| Payload bytes | KMAC entry position | Checkpoint | Blocks |
|---:|---:|---|---:|
| 1 | 0 | No | 1 |
| 127 | 17 | No | 1 |
| 128 | 16 | No | 1 |
| 129 | 16 | Yes | 2 |

Two separate one-byte calls consume two blocks. A single two-byte call consumes one. Matching chunk boundaries are part of the recovery contract.

## Correspondence and evidence

The runner checked [the two public entries](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L1086-L1245), [nonce storage](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L1056-L1067), [scalar carry](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L57-L65), [vector and scalar processing](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L719-L887), [AVX-512](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L380-L390) and [AVX2](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L561-L574) carry expressions, profile constants, and the [reference loop](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/CSX/References/reference.py#L145-L159). The [historical analysis](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/CSX/Design/RECONCILIATION.md) and [integer model](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/CSX/Design/Proofs/model.py) remain unchanged. These structural comparisons support the mathematical model. They do not establish compiled C or SIMD equivalence.

[CSX-01](../Core/README.md) and [CSX-02](../Keys/README.md) supplied the exact prerequisites. The runner checked both review digests, archives, plans, profiles, source identity and measured Lean inputs. It matched the 28 retained computational declarations in the new namespace to their original text. Earlier proof exports and their test files were excluded. The [shared qualification](https://github.com/QRCS-CORP/QSC/actions/runs/52838402273) was reused. No shared controls, historical trials, reference tests or native vectors ran.

One GitHub-hosted Ubuntu 24.04 job compiled 12 modules using Lean 4.37.0 and bundled Std with warnings treated as errors. The runner verified the compiler digest, workspace revision and 12 package revisions. The separate type check accepted all 28 clauses of `QRCS.CSX.counterStream` as one exact objective. Its logical dependencies were `propext`, `Classical.choice` and `Quot.sound`. The evidence review matched all 14 registered inputs and the [original archive](https://github.com/QRCS-CORP/QSC/actions/runs/53021060616/artifacts/18353326345) against GitHub's digest, 35 member checksums and the checksum manifest.

**Artifact SHA-256** `7eeba5d2777ef83088e76c33a1e2a820cd933d5d4a14069d84ddcb34c3e86474`

Codex performed the proof and evidence review internally. A second internal reviewer examined the statement, source mapping, admitted schedules, retained definitions and boundary cases. The [claim record](../claims.json) keeps CSX-04 through CSX-06 open. No primitive security assumption or security rating enters the counter theorem.
