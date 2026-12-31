# SCB-04 · Generation and allocation failure

**Checked exact · 2026-12-30 Eastern · QSA-LEAN-02 · QRCS-LEAN-1.0**

The caller receives exactly the requested SHAKE prefix on success. On allocation failure the output buffer stays unchanged. The context retains exactly the updates committed before the failure, including the case of zero completed fills.

[Theorem](Generation.lean) · [Registered type](Verify.lean) · [Measured revision](https://github.com/QRCS-CORP/QSC/commit/5e27734449fefc4c98d298a0e7656a0f042436cb) · [Public run 52894062236](https://github.com/QRCS-CORP/QSC/actions/runs/52894062236) · [Job 163752856453](https://github.com/QRCS-CORP/QSC/actions/runs/52894062236/job/163752856453) · [Evidence review](Results/evidence-review.json) · [Retained ZIP](Results/QSA-LEAN-02_SCB-04_18300202358.zip)

## Outcomes

For a live state with c CPU passes and memory cost m, let F₀ contain the input context and a single zeroed workspace of B = m × 2²⁰ bytes. Fⱼ is the context and workspace after j successful fills. The pass numbers used below start at zero.

| Allocation outcome | Return | Context on return | Caller buffer |
|---|---|---|---|
| Workspace request fails | false | Input context | Every byte preserved |
| First failed table request occurs at j, 0 ≤ j < c | false | Context from Fⱼ | Every byte preserved |
| All c fills complete | true | Context after c passes | First n bytes come from the final key. Any suffix is unchanged. |

[GenRun](GenRun.lean) proves that every successful prefix agrees with the same history. The [generation loop](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c#L205-L243) feeds the current key to a local SHA3 accumulator before requesting the next index table. If the request fails, that accumulator is discarded. No new key is committed. All subsequent loop positions leave the failed result unchanged. The proof records the number of commits as a mathematical counter. The public API returns a Boolean.

## Why the buffer contents matter

1. [GenMemory](GenMemory.lean) models the [scatter copies](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c#L89-L101) on real byte lists. For every prefix of t copies, the line at destination f(i) contains the new 64-byte block if i < t and its incoming bytes otherwise. The length stays B. The proof uses the [SCB-02 disjoint intervals](../Scatter/ScatterBytes.lean).
2. [GenFill](GenFill.lean) equates three quantities after each line with their indexed descriptions. These are the live buffer, incremental SHA3 state and SHAKE stream position. The first 64 bytes of each full rate block supply the copied line. Its unused tail is skipped. SCB-256 advances by 136 bytes per line and SCB-512 by 72.
3. The hash starts with the active key. After every write it absorbs [LE64(i), then LE64(f(i))](../Cost/CostTranscript.lean). After each 4096th copy it also absorbs the complete **post-write** buffer, including any lines left over from the preceding pass. The unpadded prefix length is key length + 16t + ⌊t / 4096⌋ × B. The last line is a checkpoint.
4. [GenPass](GenPass.lean) proves equality between incremental [SHA3 finalization](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4306-L4345) and a single domain-06 message. Each completed fill replaces only the active key, preserving the cache suffix, key length, rate and public costs. Its final workspace becomes the next fill's input. [Disposal](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L1266-L1275) and [initialization](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4127-L4137) both clear the sponge state, buffer and position, so this model starts each pass with a fresh SHA3 accumulator.
5. [GenOutput](GenOutput.lean) follows the [output loop](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c#L245-L261). Each step copies min(remaining, rate) bytes. For **any** sufficient number of complete SHAKE blocks their n-byte prefix equals the bytes produced by the loop. The first block already includes the first squeeze permutation. Each subsequent block advances the same 24-round state operation once.

## Boundary cases

Both profiles admit a 64-byte cache with their matching active width and rate, m = 1 MiB, c = 2 and a separate destination of rate + 1 bytes on either host width. These cases illustrate the theorem and require no additional native executions.

| Case | Consequence |
|---|---|
| Table request 0 fails | Neither key nor output changes. |
| Table request 1 fails | The first key update survives. The second update and all output writes are skipped. |
| Pass 1 after 4095, 4096 and 4097 copies | The first snapshot occurs at 4096. Unvisited lines still hold pass 0 values. |
| SCB-256 requests 1, 136 or 137 bytes | The copied lengths are 1, 136, or 136 followed by 1. |
| SCB-512 requests 1, 72 or 73 bytes | The copied lengths are 1, 72, or 72 followed by 1. |

The theorem supplies a successful table witness and an allocation pattern for every possible first failed table request. Both the state and the output are deterministic for fixed input, Keccak operation and allocation decisions, including when the tables are built separately.

## Source correspondence and limits

The model assumes a [live context](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.h#L145-L185) under exclusive ownership, valid public costs, a positive representable length and a writable destination. The model represents the destination separately from the context. The [independent reference](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/SCB/References/reference.py#L27-L44) uses the same full-rate stride and snapshot placement as C.

The proof follows the frozen source where descriptions differ. The [formal paper](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/scb_formal.pdf), section 3.3, groups index fields and snapshots and describes 64-byte blocks. C interleaves the snapshots as in Algorithm 4 and consumes one full rate block for each 64-byte copy. Algorithm 2 releases the workspace after expansion. C releases it first. The [specification](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/scb_specification.pdf) uses broader SHAKE language for key evolution. The implementation uses SHA3 for each commit. [Unnamed cSHAKE](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4588-L4606) and [final SHAKE](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4457-L4475) both select domain 1f.

This is an exact result in the Lean model for both profiles, both size_t widths, c from 1 to 1000 and m from 1 to 128 MiB. Keccak is a universally quantified, fixed state operation. The next stream state is a mathematical description of position. No primitive call count, timing, erasure, memory hardness or pseudorandomness claim follows. A second internal Codex reviewer compared the model and registered type against [SCB-04](../../../../../Common/Toolchain/Lean4/objectives.json). The C correspondence is a manual review. Compiled-code equivalence is outside the theorem.

## Verification and retention

The [workflow](https://github.com/QRCS-CORP/QSC/blob/5e27734449fefc4c98d298a0e7656a0f042436cb/.github/workflows/assurance-qsa-lean-02-generation.yml) verified all three retained prerequisite records and archives. It compiled 13 unchanged helper modules and seven SCB-04 modules, including the type and axiom check. Only QRCS.SCB.generation was checked as a registered export. Earlier export checks, shared qualification controls and native tests were excluded.

The public Ubuntu 24.04 x86-64 job succeeded on attempt 1. It verified the Lean 4.37.0 digest, qualified workspace revision and 12 package pins. It used bundled Std without an external package build or Mathlib cache. The [evidence review](Results/evidence-review.json) binds all 22 [registered inputs](plan.json), the complete theorem type, allowed axioms (Classical.choice, Quot.sound, propext), 52 archive members and 51 internal checksums. The [claim record](../claims.json) identifies the seven source files and all model digests.

**Original archive SHA-256**

`f7ce3174727643392f073ba6f555b0a2fec3030dda4f5c2d361efbabb2a66a4f`

Verify the component and the retained artifact from a Linux checkout without running Lean.

```bash
set -euo pipefail
cd Assurance/Components/SCB/Design/Lean4
sha256sum -c SHA256SUMS
work=$(mktemp -d)
unzip -q Generation/Results/QSA-LEAN-02_SCB-04_18300202358.zip -d "$work"
(cd "$work" && sha256sum -c SHA256SUMS)
```
