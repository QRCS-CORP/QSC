# QSA-LEAN-10 · Shared Keccak, sponge, SHA3 and SHAKE specifications

**Checked exact** · QRCS-LEAN-1.0 · 1 January 2027 · Internal design assurance

All nine propositions are checked across two linked public QSC runs on Ubuntu 24.04. Seventeen byte outputs matched the independent Python calculation. The twelve standard-mode outputs also matched hashlib. No earlier qualification control or construction objective was scheduled.

Measured [revision 5](https://github.com/QRCS-CORP/QSC/commit/781e6ddfaf4c4cb552f86aa2e9c63f0ed97adcf3) · [Hosted job](https://github.com/QRCS-CORP/QSC/actions/runs/53194990505/job/164728837566) · [Statement freeze](plan.json) · [Review and member digests](Results/evidence-review.json) · [Archive checksums](Results/SHA256SUMS)

| ID | Checked statement | Model |
|---|---|---|
| L10-01 | Prove both 200-byte state round trips and the little-endian lane bit address at every coordinate. | [layout](KeccakLayout.lean) |
| L10-02 | Prove offset and round-table bounds, pi routing in both directions, fused lane rotation and round-constant placement. | [routing](KeccakRound.lean) |
| L10-03 | Connect the executable round and every scheduled prefix to the five reference steps and both byte interfaces at 24 rounds. | [permutation](KeccakPermutation.lean) |
| L10-04 | Prove arbitrary output length, consistent prefixes, first-block order and transitions between blocks. | [squeezing](KeccakSqueeze.lean) |
| L10-05 | Show that arbitrary partitions finalize to the padded transcript with empty pending bytes and the specified output. | [absorption](KeccakAbsorb.lean) |
| L10-06 | Distinguish the SHA3 and SHAKE padded inputs, including single-byte and block-aligned endings. | [delimiters](KeccakAbsorb.lean) |
| L10-07 | Bind all rate and digest sizes, verify legal rates and the SHA3 capacity relation. | [profiles](KeccakModes.lean) |
| L10-08 | Prove SHA3 output length, agreement with the first-block interface and partitioned finalization for all five profiles. | [hashes](KeccakModes.lean) |
| L10-09 | Prove length, prefix consistency and partitioned finalization for every byte request under all three SHAKE profiles. | [xofs](KeccakModes.lean) |

## Execution and retention

| Run | Outcome | Original archive | Hosted member digests verified |
|---|---|---|---:|
| [53193332913](https://github.com/QRCS-CORP/QSC/actions/runs/53193332913) | failure | [18422976620](Results/QSA-LEAN-10_18422976620.zip) | 26 |
| [53193520150](https://github.com/QRCS-CORP/QSC/actions/runs/53193520150) | failure | [18423395846](Results/QSA-LEAN-10_18423395846.zip) | 28 |
| [53193713616](https://github.com/QRCS-CORP/QSC/actions/runs/53193713616) | cancelled | [18424065375](Results/QSA-LEAN-10_18424065375.zip) | 0 |
| [53194625926](https://github.com/QRCS-CORP/QSC/actions/runs/53194625926) | failure | [18423512187](Results/QSA-LEAN-10_18423512187.zip) | 34 |
| [53194990505](https://github.com/QRCS-CORP/QSC/actions/runs/53194990505) | success | [18423278237](Results/QSA-LEAN-10_18423278237.zip) | 33 |

Revisions 1 and 2 stopped before checking registered statements. The first needed current conditional rewrite names. The second needed definitional equality for the fused rotation and lane routing. Revision 3 compiled the sources and stalled in the executable example driver. A [one-time cancellation job](https://github.com/QRCS-CORP/QSC/actions/runs/53194534736) ended that evaluation. The partial ZIP matched GitHub’s digest. Its member hashes were computed after download because cancellation prevented a hosted member manifest. The proof workflow is read-only.

[Revision 4](https://github.com/QRCS-CORP/QSC/actions/runs/53194625926) materialized 25 lanes per round and proved equivalence with the reference schedule. All 17 examples passed. The independent type-checking file had one syntax error. A generator truncated the first registered type at the named width argument in `BitVec.ofFin (w := 8)`. Lean processed the other eight complete statements and reported all nine axiom sets. The run failed overall. Only the unaffected checks and example records were reused.

Revision 5 restores the exact L10-01 proposition from its unchanged source. The plan records both type digests and the reason. A dedicated LayoutCheck.lean checks this proposition in isolation. The full Verify.lean is the corrected rendering for reference. The recovery job checks the prior archive, every member digest, identical model sources and the unaltered eight propositions. It rejects any other diagnostic, unexpected output or unapproved axiom. It executes no previous example, completed statement or qualification control. The combined register attributes each check to its original run.

Each ZIP is preserved byte for byte. The final archive contains the corrected plan, sources, measured environment, exact commands, layout check, retained example outputs, original verifier log and combined statement audit. The review identifies the run responsible for each type and axiom report. No result from revisions 1 through 3 contributes to acceptance.

## What the proofs establish

The specification operates on whole bytes. It places byte z of lane (x,y) at offset 8(x + 5y) + z, with the low byte first. Each round applies θ, ρ, π, χ and ι in order. Lean checks the two layout conversions, the forward and reverse π coordinate equations, the fused rotation and routing step and equality between the executable round schedule and the mathematical definition through all 24 rounds. The byte interfaces use either Fin 256 or BitVec 8. The SCB adapter always selects Keccak-f[1600]. Only the 24-round call is in scope.

The sponge starts from 200 zero bytes. It XORs complete rate blocks into the rate portion, permutes and buffers any partial block. Partitioning the message into any list of chunks, including empty chunks, yields the same final state and output as processing the entire message. The last padded block is permuted before reading the first output block. One more permutation supplies each subsequent block. A longer request has the shorter output as its prefix.

For a common input and rate the delimited SHA3 and SHAKE transcripts differ. With one byte free they end in 0x86 and 0x9f respectively. A block-aligned message, including an empty message, gets a full extra block. This statement concerns the padded inputs and makes no claim of distinct digests.

## Profile mapping

The reference is [FIPS 202](https://doi.org/10.6028/NIST.FIPS.202), sections 3–6 and Appendix B. Capacities follow from 1600 minus eight times the byte rate. The QSC extensions are separate from the six standard modes.

| Mode | Rate (bytes) | Capacity (bits) | Suffix | Output (bytes) | QSC one-shot mapping |
|---|---:|---:|---|---:|---|
| SHA3-224 | 144 | 448 | 0x06 | 28 | Reference only |
| SHA3-256 | 136 | 512 | 0x06 | 32 | qsc_sha3_compute256 |
| SHA3-384 | 104 | 768 | 0x06 | 48 | Reference only |
| SHA3-512 | 72 | 1024 | 0x06 | 64 | qsc_sha3_compute512 |
| SHAKE128 | 168 | 256 | 0x1f | n | qsc_shake128_compute |
| SHAKE256 | 136 | 512 | 0x1f | n | qsc_shake256_compute |
| QSC SHA3-128 | 168 | 256 | 0x06 | 16 | qsc_sha3_compute128 |
| QSC SHAKE512 | 72 | 1024 | 0x1f | n | qsc_shake512_compute |

### Implementation correspondence

The source mapping uses [sha3.h](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.h) and [sha3.c](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c) at the QRCS-LEAN-1.0 source revision. The runner matched both Git blobs. The header supplies the QSC rate, suffix, size and round-count constants.

| Lean definition | Reviewed QSC behavior |
|---|---|
| load, store | Little-endian 64-bit lanes and sequential byte representation in the absorb and output paths |
| roundSpec, roundExec, keccakF | qsc_keccak_permute with the 24-round compact and unrolled paths. The compact implementation groups two rounds per iteration. The runner compares all first 24 round constants with the source and regenerates the rotation table from the coordinate orbit. |
| feed, finish, finalizeBytes | qsc_keccak_absorb, qsc_sha3_update and qsc_sha3_finalize. The SHA3 path uses the delimited suffix and high final bit. |
| sponge, squeeze | keccak_oneshot, qsc_shake_initialize and qsc_keccak_squeezeblocks. The C path can delay the final permutation until the first squeeze. The model stores the post-permutation state and emits the same first block in the reviewed order. |

The API mapping assumes valid buffers, representable sizes, legal parameters and initialized contexts. The mathematical model gives the empty byte sequence a meaning independently of C pointer validity. This review does not establish machine-checked equivalence of C, optimized backends, compiler output or timing behavior.

## Verification boundaries

The nine propositions are checked at their frozen types using Lean 4.37.0 with warnings treated as errors. Their dependency reports are restricted to propext, Classical.choice and Quot.sound. The runner verifies the compiler digest, pinned workspace and twelve dependency revisions. The Lean sources use Std and three unchanged SCB-01 import modules. No Mathlib cache or prior control suite is needed. The shared assumption register and the SCB-01, QSA-LEAN-05 and toolchain evidence are matched by digest.

The separate example driver checks the 200-byte zero-state permutation plus two ascending-byte messages per profile, of lengths rate minus one and rate. SHAKE requests twice the rate plus three bytes. The Python comparison uses a forward coordinate traversal, generated rotations and an LFSR for round constants. The six standard modes are also compared with hashlib. The executable comparisons are supplementary and supply no proof premises.

This internal review establishes functional specification results for byte messages. The permutation result establishes reference correspondence through 24 rounds. A proof of bijectivity of the full transformation, arbitrary bit-length messages, variable rounds, cSHAKE and KMAC framing, and estimates of primitive security remain outside this scope. All existing security assumptions and ratings remain unchanged.
