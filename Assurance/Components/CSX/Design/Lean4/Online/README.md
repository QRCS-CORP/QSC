# CSX-06 · Retained-state security

**Checked conditional · 2026-12-31 Eastern · QSA-LEAN-04 · QRCS-LEAN-1.0**

[Theorem](OnlineSecurity.lean) · [Type check](Verify.lean) · [Plan](plan.json) · [Measured commit](https://github.com/QRCS-CORP/QSC/commit/5c13503925b8c0276ecc1c79c678651c3f767c9f) · [Run 53053453108](https://github.com/QRCS-CORP/QSC/actions/runs/53053453108) · [Job 164281087213](https://github.com/QRCS-CORP/QSC/actions/runs/53053453108/job/164281087213) · [Review](Results/evidence-review.json) · [Retained artifact](Results/QSA-LEAN-04_CSX-06_18366018702.zip)

## What Lean proved

For either round count, [QRCS.CSX.onlineSecurity](OnlineSecurity.lean) bounds the privacy advantage and the probability of the first fresh acceptance under the [online assumptions](OnlinePremises.lean). The proof permits multiple checkpoints on a retained context. It requires one classical user, one uniform 64-byte master key, a fixed effective name and a single profile per key domain.

| Profile | Privacy advantage with rejecting checks | First fresh acceptance |
| --- | --- | --- |
| CSX-512/20 | min(½, D + S₂₀) | min(1, D + O + v / 2⁵¹²) |
| CSX-512/40 | min(½, D + S₄₀) | min(1, D + O + v / 2⁵¹²) |

The [two profile instances](OnlineProfiles.lean) take separate hypotheses. Privacy measures the absolute difference between the correct hidden-bit guessing probability and one half. The first-acceptance bound holds for either challenge bit. The integrity experiment terminates at the first successful fresh verification.

## Assumptions and their scope

| Term | Required replacement experiment |
| --- | --- |
| D | Replace the jointly derived stream and KMAC keys by independent uniform 64-byte keys. The real keys use offsets 0 and 72 under the effective name. |
| Sᵣ | Replace the selected keyed output after feed-forward by a uniform function from 128-bit counters to 128-byte blocks. |
| O | Replace the online 512-bit checkpoint tag function by a single consistent uniform function on complete bounded histories. Cover h genuine disclosures, v checks and all prefix processing, including continuation after a squeeze. |

The primitive bounds must apply to the actual simulator tests at their charged costs. The public Keccak environment is shared by derivation, keyed initialization and record processing. The coverage conditions quantify over the independent strategy tape, both challenge bits and every applicable companion key. The [one-shot result](../Fresh/README.md) does not establish O. Justifying small numerical values for any of these gaps remains a separate task.

## State and history

The [history model](OnlineChain.lean) records the starting nonce and the ordered associated-data and ciphertext calls, including empty associated data and every checkpoint position. The nonce selects a fixed or independently authenticated finite schedule. Both message alternatives in an issue have the same public shape. Payload calls are nonempty. Each sender advances one history per starting nonce and uses disjoint encrypted counter intervals. Exclusive ownership, valid buffers and full tags are required.

The [continuation proof](OnlineLink.lean) equates replay from the original keyed state with processing the next call from the live state. Each checkpoint absorbs the updated cumulative byte count. The first 64 bytes of the squeezed state supply the tag. The lanes, advanced counter and cumulative count persist. Only the pending KMAC buffer clears. Reconstructing a prefix applies every earlier squeeze in order. The [admission proof](OnlinePermit.lean) links permitted histories to the sender and receiver operations.

The caller must hold nonfinal plaintext in quarantine. Successful verification releases the pending and current bytes. A mismatched tag leaves the current output unchanged, disposes of the context and requires the caller to discard pending bytes. The modeled receiver is then closed for that initial nonce. Previously released records stand.

## Games and reductions

The [game](OnlineGame.lean) uses an independent fair bit for all left-or-right encryption choices. A finite uniform private tape selects an adaptive strategy. At a nonfinal issue the strategy receives ciphertext only. At a checkpoint it also receives the full tag. Each check requires an authorized prefix whose previous checkpoints were issued. The candidate terminal history must be unissued. The [policy proof](OnlinePolicy.lean) relates that freshness condition to the actual tag comparison. Protocol-level replay filtering and context ownership remain caller duties.

- For privacy, the simulator follows rejection continuations. It replaces the joint keys, fixes the independent MAC key and computes checkpoint replies locally. The [stream simulation](OnlineScript.lean) uses distinct encrypted counters. The [uniform-function equivalence](../Fresh/FreshTable.lean) and [equal-shape coupling](../Fresh/FreshBlind.lean) remove dependence on the challenge bit.
- For integrity, a separate reduction replaces the joint keys, fixes the independent stream key and uses the full-history tag interface. [Tag accounting](OnlineAudit.lean) charges the terminating check and every earlier check. Finite counting bounds the chance of a first fresh match against the ideal table by v / 2⁵¹².
- The [hybrid inequalities](OnlineHybrid.lean) and [averaging argument](OnlineBounds.lean) give the capped results above. Neither experiment addresses security after a successful fresh forgery.

## Resource accounting

The [execution counts](OnlineCounts.lean) bound actual disclosures by h, attempts by v, and their sum by h + v. A successful fresh check counts toward v. The attempt limit applies across eligible receivers. Each failed check closes its receiver.

Let σ bound encrypted blocks and T cover local work and interface steps. Let B cover the sum of complete framed prefix lengths plus one unit per event in each prefix. The same prefix is charged again whenever the simulation processes it again. The [time bound](OnlineCost.lean) is

`setup + T + σ × block + (h + v) × record + B × byte`

The coefficients are symbolic upper charges. The byte coefficient covers event handling and replayed squeezes. The record coefficient covers the terminal disclosure or comparison. The simulator follows rejection branches or stops at first acceptance and never needs to decrypt a successful guess.

## Checked example

[Two one-byte checkpoints](OnlineExample.lean) use two consecutive counters. The receiver continues after the first checkpoint and tests a different ciphertext at the second slot. The proof checks both possible verdicts in the ideal table and the exact one-attempt probability 2⁻⁵¹².

| Access | Framed prefix bytes | Event units | Total |
| --- | ---: | ---: | ---: |
| First checkpoint | 25 | 1 | 26 |
| Second checkpoint | 50 | 2 | 52 |
| Fresh check after the first checkpoint | 50 | 2 | 52 |
| **Total** | **125** | **5** | **130** |

Here h = 2, v = 1, σ = 2 and T = 8. The illustrative gaps D = Sᵣ = O = 1/1000 yield strict bounds below the trivial caps. They are hypothetical. The separate consistency witness admits every test with unit gaps and the same nonempty schedule.

## Correspondence and retained evidence

The [runner](run.py) checks the retained [key layout](../Keys/README.md), [counter stream](../Counter/README.md) and [record semantics](../Record/README.md) prerequisites. It binds ten record dependencies and fourteen finite-game helpers to earlier measured inputs. It excludes the five previous objective exports, their example suites and the seven shared qualification controls.

Source correspondence covers [initialization](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L889-L1027), [associated data and transforms](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L1028-L1245), [finalization and disposal](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L916-L942), [KMAC](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4693-L4719), [padding](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L1278-L1345), [squeeze and update](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4102-L4188) and the [independent reference](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/CSX/References/reference.py). The [source reconciliation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/CSX/Design/RECONCILIATION.md) describes the historical 40-round single-call scope. The online assumption explicitly covers retained state for each current profile.

One GitHub-hosted Ubuntu 24.04 job checked the 35-clause registered proposition with Lean 4.37.0 and warnings treated as errors. All 40 modules completed. The axiom closure contains `propext`, `Classical.choice` and `Quot.sound`. Verification matched 42 planned inputs, 12 package pins and 91 internal checksums. The artifact SHA-256 is `b4d3a59ff848392e822dfde1301a8c7ecade0b65a8f2e21081da27154cacdc0e`.

The [claim record](../claims.json) preserves the hypotheses and source pins. This is an internally reviewed Lean reduction with structural source checks. It provides no numerical security rating, C or binary equivalence, side-channel guarantee, multi-user or quantum bound, or independent certification.
