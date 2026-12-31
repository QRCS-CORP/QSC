# RCS-02 · Round keys, KMAC key and tag lengths

**Checked exact · 2026-12-30 Eastern · QSA-LEAN-03 · QRCS-LEAN-1.0**

For every byte stream from a single authenticated RCS expansion, the round keys occupy the prefix starting at byte zero. The KMAC key occupies the beginning of the next full rate block. Lean proves that every round-key position precedes every KMAC-key position and that changing unused bytes cannot change either extracted key.

[Theorem](KeyLayout.lean) · [Type check](Verify.lean) · [Plan](plan.json) · [Measured commit](https://github.com/QRCS-CORP/QSC/commit/7e90034dacf06870ebc4337a19264989adf4d5fd) · [Run 52901501224](https://github.com/QRCS-CORP/QSC/actions/runs/52901501224) · [Job 163777133923](https://github.com/QRCS-CORP/QSC/actions/runs/52901501224/job/163777133923) · [Evidence review](Results/evidence-review.json) · [Retained archive](Results/QSA-LEAN-03_RCS-02_18302639143.zip)

## Verified byte layout

All positions start at zero. The right endpoint of each interval is excluded. The last column gives the size of each of the input key, derived KMAC key and full authentication tag.

| Profile | Rate | Schedule squeezes | Round-key bytes | Unused bytes before KMAC | KMAC-key bytes | Each key and tag |
|---|---:|---:|---|---|---|---:|
| RCS-256/14 | 136 | 4 | [0, 480) | [480, 544) | [544, 576) | 32 |
| RCS-256/22 | 136 | 6 | [0, 736) | [736, 816) | [816, 848) | 32 |
| RCS-512/21 | 72 | 10 | [0, 704) | [704, 720) | [720, 784) | 64 |
| RCS-512/30 | 72 | 14 | [0, 992) | [992, 1008) | [1008, 1072) | 64 |

For R rounds there are R + 1 keys, including whitening. Let E = 32(R + 1) and let r be the rate in bytes. The schedule consumes N = ceil(E / r) whole blocks, leaving the cursor at A = Nr. KMAC uses bytes [A, A + M) of the next squeeze. M is 32 or 64. That last squeeze advances the cursor to A + r even when M is smaller than r.

## What Lean checked

1. [Profile selection](KeyProfile.lean) accepts exactly the 32- and 64-byte key lengths, given valid remaining parameters. The build switch selects default or extended rounds. The two authenticated names are 17 bytes each, consisting of 01, eight zero bytes, a selector and the seven ASCII bytes of RCSK256 or RCSK512. They match the independent reference. The [C definitions](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L7-L84), [key dispatch](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L2020-L2058) and [public sizes](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.h#L149-L176) fix these choices.
2. [Squeeze loop](KeySqueeze.lean) starts with a byte position and a remaining length. Each step takes the smaller of the remaining length and the rate from a full block. It advances the stream position by the full rate. Induction proves both the contiguous byte result and the number of squeezes for every positive rate and every requested length. The proof derives the cursor from the loop.
3. [Key extraction](KeyExtract.lean) performs the additional squeeze. Both resulting lists equal the corresponding slices of [the reference's single output string](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/References/reference.py#L112-L127). The equality holds byte for byte for every stream, including the first and last positions of each slice. Agreement on the used positions alone suffices for equal derived material.
4. [Storage](KeyStore.lean) and [schedule indexing](KeySchedule.lean) show that byte j of key i is stream byte 32i + j. Every copied position has a unique pair of indices. The eight 32-bit words per key use the [big-endian load and store](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/intutils.c#L72-L112) before [bitplane preparation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L935-L960). The alternative representation uses two consecutive 16-byte lanes. Every logical source index is inside the copied buffer. Both give the same 32-byte block for every round, including whitening and the final round.
5. [The authenticated interface](KeySchedule.lean) selects the rate, key, name and customization for one XOF stream. The copied key length is the [KMAC initialization](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4698-L4713) key size. [Finalization](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L1788-L1808) requests the full 32- or 64-byte tag. Lean checks the size of that request independently of the tag bytes.

## Boundary cases

- In RCS-256/14 the first three squeezes supply 408 bytes. The fourth contributes 72 of its 136 bytes. The remaining 64 bytes are skipped. The fifth squeeze supplies KMAC bytes 544 through 575.
- In RCS-256/22 the sixth squeeze contributes 56 bytes and leaves 80 unused. The seventh starts at 816.
- The last schedule squeeze contributes 56 of 72 bytes in both RCS-512 profiles. Their KMAC keys start at 720 and 1008, respectively. The last key byte is at 783 or 1071.
- For each build mode, a 32-byte or 64-byte input key with empty personalization is admitted by the key-length branch. Lengths 0, 31, 33, 63 and 65 are rejected. The generic loop also covers zero bytes and exact rate multiples. No extra block is charged for an already aligned schedule.
- A constant stream is allowed. It makes the distinction between disjoint positions and independent values explicit. The theorem places no randomness premise on a stream.

## Correspondence and limits

The [formal paper, section 2.4](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/rcs_formal.pdf) describes discarding the unused suffix and squeezing again. The [specification 1.0g](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/rcs_specification.pdf) summarizes two extraction stages. At the implementation level [rcs_secure_expand](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L1822-L1936) makes one single-block call per schedule iteration and one further call for KMAC. [cSHAKE](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4609-L4612) delegates to [the whole-block squeeze loop](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4102-L4126). The [current profile reconciliation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/Design/RECONCILIATION.md) supplies the 14/21 defaults and 22/30 extended counts. RCS-512 uses QSC's 72-byte rate.

The proof concerns one expansion under the authenticated profile, with a valid context, nonce and customization. It establishes separation within that expansion. It makes no claim about separation across profiles, statistical independence, joint pseudorandomness, compiled backend equivalence, erasure or authentication security. The byte stream abstracts cSHAKE output. The full tag check concerns its requested size. C and Python correspondence is a manual review.

## Hosted evidence

One GitHub-hosted Ubuntu 24.04 job checked the exact registered type on attempt 1 using Lean 4.37.0 with warnings treated as errors. The import graph includes seven new modules and two unchanged helpers, [RcsByte](../Core/RcsByte.lean) and [RcsLayout](../Core/RcsLayout.lean). Only the RCS-02 export was checked. RCS-01 has no prerequisite role for this objective. The job reused [qualification](https://github.com/QRCS-CORP/QSC/actions/runs/52838402273), matched all 12 package pins and imported bundled Std. It executed no previous tests or qualification controls.

The review matched 7 QSC source blobs, both reference digests, 11 plan inputs, the measured revision and the job log. The only reported logical dependencies are `propext`, `Classical.choice` and `Quot.sound`. All 29 member checksums in the 30-entry ZIP matched. The retained [artifact 18302639143](https://github.com/QRCS-CORP/QSC/actions/runs/52901501224/artifacts/18302639143) has SHA-256 `13b86223256b1ecfe880d2ea4df67d241a5fc743e8132bf699dcdc419e57377f`.

Codex completed the internal proof and evidence review on 2026-12-30 Eastern. A second internal Codex reviewer who did not author the modules reviewed the proposition, source mapping, assumptions and profile examples. No material discrepancy remains for RCS-02. This disposition is internal engineering assurance.
