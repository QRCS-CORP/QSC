# RCS-06 · Retained-state security

**Checked conditional · 2026-12-31 Eastern · QSA-LEAN-03 · QRCS-LEAN-1.0**

[Theorem](OnlineSecurity.lean) · [Type check](Verify.lean) · [Plan](plan.json) · [Measured commit](https://github.com/QRCS-CORP/QSC/commit/70766d64b4064a6727af5bac08dd04fdac2278df) · [Run 52912599659](https://github.com/QRCS-CORP/QSC/actions/runs/52912599659) · [Job 163813376727](https://github.com/QRCS-CORP/QSC/actions/runs/52912599659/job/163813376727) · [Review](Results/evidence-review.json) · [Retained artifact](Results/QSA-LEAN-03_RCS-06_18308471224.zip)

The theorem bounds encryption privacy and the chance of a first fresh full-tag acceptance across a sequence of checkpoints. It applies to one classical, adaptive strategy under one uniform master key. The profile and customization remain fixed. Each admitted session starts at a distinct nonce and has one owner. The sender retains the counter, cumulative length and squeezed state after each checkpoint.

## Quantitative conclusions

| Experiment | Checked bound |
|---|---|
| Absolute deviation of a correct encryption challenge guess from 1/2, with verification forced to reject | min(1/2, D + P + σ(σ−1)/2^257) |
| Probability of the first fresh acceptance, for either fixed challenge bit | min(1, D + O + v/2^t) |

| Profile | Rounds | Key and full tag bits t | KMAC rate in bytes |
|---|---:|---:|---:|
| RCS-256 default | 14 | 256 | 136 |
| RCS-256 extended | 22 | 256 | 136 |
| RCS-512 default | 21 | 512 | 72 |
| RCS-512 extended | 30 | 512 | 72 |

[The primitive experiments](OnlinePremises.lean) require three externally justified upper bounds in a shared public Keccak environment.

| Term | Replacement |
|---|---|
| D | Replace the joint schedule and MAC key derived under one uniform master by independent uniform material of the specified widths. |
| P | Replace the keyed profile block permutation by a uniform permutation on distinct 256-bit counter inputs. |
| O | Replace the online keyed initialization and continuation interface by a single consistent uniform full-tag table on complete admitted histories. |

The tests must cover both joint simulators and each fixed companion key and challenge bit at the charged costs. The one-shot KMAC assumption F from [RCS-05](../Fresh/README.md) does not establish O. The real interface keeps each post-squeeze state. It never samples an independent root at a checkpoint. Neither the idealized secret-root estimate in the [historical review](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/Design/CHAINED-STATE-REVIEW.md) nor a numerical primitive advantage is assumed as a fact.

## Admitted histories

[The game](OnlineGame.lean) fixes the public schedule before interaction. Its map from starting nonces to finite call lists specifies every AAD width, chunk width and finalization flag. The common schedule in the design review uses the same list for all starts. The proof requires the online bound for the chosen schedule. No adversarial reframing, context cloning, rollback or state export is covered.

Encryption can interleave sessions. Each request extends the latest ciphertext history for its session by the agreed AAD calls and one new chunk. The challenge alternatives share that history and width. One hidden fair bit selects the same side throughout. A nonfinal chunk returns ciphertext alone. A checkpoint returns a full tag as well. Empty chunks consume no block but advance the call position. Every consumed counter range is disjoint, with a representable successor.

The [bounded history table](OnlineChain.lean) retains the start and every event, including earlier finalization flags. All reached tag addresses are in range. [The policy proof](OnlinePolicy.lean) uses RCS-04 decoding to identify a history from authenticated bytes at the agreed session and slot. Different positions are separate table addresses. Real tag behavior across positions is covered by O.

Every prior checkpoint on a submitted verification path must have been issued. The receiver excludes issued terminal histories externally, submits only eligible checks and closes that receiving session on failure. The proof shows that the replay filter cannot hide an eligible match. Earlier plaintext stays quarantined until successful verification and is discarded on failure. The integrity experiment stops at its first fresh match. RCS-06 makes no live-decryption privacy claim.

## Reduction and costs

1. [State correspondence](OnlineLink.lean) proves that replaying any prefix and then continuing reaches the same modeled context as processing the entire history. [Admission](OnlinePermit.lean) derives peer guards from public bounds. The sender and receiver use the joint key slices. A final tag is extracted from the squeezed lanes, and only the pending buffer is cleared.
2. [The block simulator](OnlineScript.lean) handles tags locally with the independent MAC key after joint replacement. It skips empty block requests. Its trace is duplicate-free and within the block budget σ. Sampling without replacement costs at most σ(σ−1)/2^257 relative to independent pads. Equal-width alternatives then give the same adaptive view.
3. [The online simulator](OnlineAudit.lean) computes encryption locally with the independent round keys. Only finalized histories reach its tag interface. It answers disclosures consistently and compares guesses until first success. Counting still-undisclosed table entries bounds the probability of a fresh match by v/2^t without an independence assumption between guesses.
4. [The two reductions](OnlineHybrid.lean) separately charge D. [Finite averaging](OnlineBounds.lean) uses independent uniform strategy coins, the uniform master and the fair challenge bit. The two bounds have separate experiments.

| Budget | Definition |
|---|---|
| h | Genuine tag disclosures, one per successful sender checkpoint. Earlier authorized prefixes are drawn from these disclosures. |
| v | Submitted fresh verification attempts, including the first match if there is one. |
| σ | Sum of ceil(chunk bytes / 32) over encryption calls, including unused tail bytes of each consumed block. At most 2^256. |
| L | Sum of whole-path charges through every issued chunk and verification. Each charge counts all authenticated bytes and one unit per call in that history. |
| T | Local strategy work with an additional interface step at each node. |

[The symbolic simulator cost](OnlineCost.lean) is setup + T + σ × block + (h + v) × record + L × byte. Setup covers joint derivation and customization. Record covers each terminal tag decision. The byte coefficient also prices each replayed call, including empty AAD and previous squeezes. Full histories are charged again on every visit, even if a simulator can cache them. These prices require external calibration.

## Checked example

[The witness](OnlineExample.lean) uses two one-byte checkpoints at the same session and one fresh attempt with a different ciphertext in the second slot. The first ciphertext stays fixed. The two encryption calls use two blocks in total. The three charged paths use 42 + 84 + 84 = 210 units, including repeated prefix processing. The ideal guess term is 2^−t. Lean checks both comparison outcomes under consistent example tables for every profile. The hypothetical D = P = O = 1/1000 shows that the expressions can be informative. These values are illustrative only.

## Evidence and scope

The source comparison uses the pinned [key expansion](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L1822-L1948), [MAC processing](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L1788-L1821), [counter and AAD guards](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L1979-L2088), [extended transform](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c#L2190-L2287), [KMAC](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4693-L4719), [squeeze and buffer erasure](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L1278-L1342) and [caller contract](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.h#L285-L330). The [independent reference](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/References/reference.py#L112-L127) and [formal paper](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/rcs_formal.pdf) cover the fresh case. The [profile review](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/Design/RECONCILIATION.md), [specification](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/rcs_specification.pdf) and [continuation review](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/RCS/Design/CHAINED-STATE-REVIEW.md) explain the distinction. This is a manual mapping. The historical design disposition and author review remain separate. No multi-user, quantum, cross-profile, compiled C equivalence or side-channel claim follows.

One public Ubuntu 24.04 job checked the 30 clauses of one registered objective with Lean 4.37.0. The [toolchain qualification](https://github.com/QRCS-CORP/QSC/actions/runs/52838402273) and [RCS-02](https://github.com/QRCS-CORP/QSC/actions/runs/52901501224), [RCS-03](https://github.com/QRCS-CORP/QSC/actions/runs/52905210657) and [RCS-04](https://github.com/QRCS-CORP/QSC/actions/runs/52908692065) are retained prerequisites. Fourteen reusable modules from [RCS-05](https://github.com/QRCS-CORP/QSC/actions/runs/52910716834) supply supporting definitions and lemmas. All 42 imported modules were built as dependencies alongside 14 new modules. Earlier objective exports, examples and shared controls were excluded.

The independent type check accepted the full statement. Lean reported only `propext`, `Classical.choice` and `Quot.sound`. The internal review checked the source bindings, commands, versions, 12 package revisions, action pins, logs, archive digest and 123 internal checksums. The [claim record](../claims.json) preserves the exact assumptions and limits.

**Archive SHA-256** `a7e57f083b6e5528ab7bfee13a3b2a49ca6e9db7dfd0c9cb4200ea7b879505d6`
