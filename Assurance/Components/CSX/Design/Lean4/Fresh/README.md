# CSX-05 · Fresh-context security

**Checked conditional · 2026-12-31 Eastern · QSA-LEAN-04 · QRCS-LEAN-1.0**

[Theorem](FreshSecurity.lean) · [Type check](Verify.lean) · [Plan](plan.json) · [Measured commit](https://github.com/QRCS-CORP/QSC/commit/104c8e939defe1d9c0b5dc891aa45f9d8e3bff1f) · [Run 53035825644](https://github.com/QRCS-CORP/QSC/actions/runs/53035825644) · [Job 164223101673](https://github.com/QRCS-CORP/QSC/actions/runs/53035825644/job/164223101673) · [Review](Results/evidence-review.json) · [Retained artifact](Results/QSA-LEAN-04_CSX-05_18359686136.zip)

## Result

The [registered theorem](FreshSecurity.lean) derives three bounds for one classical user, a uniform 64-byte master key and one fixed effective name and round profile. Lean proves the implication from the [primitive bounds and simulator coverage](FreshPremises.lean). Applying it to deployed CSX requires justification of those premises.

Let U = D + Sᵣ and J = D + F + v / 2⁵¹². Privacy advantage is the absolute difference between the probability of guessing an independent fair bit correctly and one half. Integrity measures a probability, with a separate bound for either value of the challenge bit.

| Target | Upper bound |
| --- | --- |
| Encryption privacy with a rejecting verification interface | min(½, U) |
| First fresh acceptance in at most v verification attempts | min(1, J) |
| Authenticated-encryption privacy with live, replay-filtered decryption | min(½, U + J) |

The [profile instances](FreshProfiles.lean) quantify the assumptions separately. Each profile uses a 128-bit counter, 128-byte output blocks and a 64-byte tag.

| Profile | Stream assumption | Privacy term | Integrity term |
| --- | --- | --- | --- |
| CSX-512/20 | S₂₀ for 20 rounds and feed-forward | D + S₂₀ | D + F + v / 2⁵¹² |
| CSX-512/40 | S₄₀ for 40 rounds and feed-forward | D + S₄₀ | D + F + v / 2⁵¹² |

## Experiment

The [query tree](FreshGame.lean) lets the strategy select its next issue or check from all previous replies. A finite uniform private tape selects a deterministic tree independently of the key and challenge bit. The same bit chooses the left or right plaintext across the experiment. Each issue supplies a common header and equal-length alternatives. The reply contains the ciphertext and its full tag.

Each request starts in a fresh, exclusively owned context. The public schedule fixes the ordered associated-data widths and assigns a payload width to each nonce. Each payload is nonempty and finalized once. Every admitted request meets the host-size, total-byte, tag-space and counter-successor guards. Encryption reserves a new nonce and a disjoint interval of counters, including the last partially consumed block. Callers enforce these allocation rules outside CSX. Verification uses valid buffers and a full readable tag.

The address is the exact bounded sequence of authenticated bytes. Each nonempty associated-data value contributes its bytes and a four-byte little-endian length. The remaining fields are the 16-byte starting counter, ciphertext and the eight-byte payload length. Under the schedule, equality of addresses is equivalent to equality of headers and ciphertexts. Empty associated-data calls contribute no bytes.

The [real receiver](FreshBridge.lean) returns plaintext only on a matching tag. The game rejects issued addresses, excluding challenge decryption and exact replays. At an issued address the only matching tag would reproduce the issued pair. Other checks may repeat and every check uses budget. The comparison game rejects all checks. A failed check releases nothing.

## Assumptions

| Term | Required primitive experiment |
| --- | --- |
| D | Replace the jointly derived stream and MAC keys by two independent uniform 64-byte keys. The real pair comes from offsets 0 and 72 in one cSHAKE stream. |
| Sᵣ | Replace the selected keyed counter-to-output function after feed-forward by one uniform random function from 128-bit counters to 128-byte blocks. |
| F | Replace fresh-context, one-shot full-tag KMAC by one consistent uniform function from bounded transcript bytes to 512-bit tags. |

The [family](FreshInputs.lean) shares one public Keccak parameter across derivation, KMAC initialization and record processing. The reduction uses one joint derivation draw. Distinct offsets establish the layout. Independence enters through D. Each bound must apply in this environment with the other simulated interfaces present.

The class predicates describe the primitive tests eligible for each bound. Coverage includes both joint-key tests, every fixed challenge bit and tape, and every fixed local companion key for the stream or tag simulator. The bounds and coverage are explicit hypotheses. They require evidence for any proposed numerical instantiation.

## Reduction and costs

1. [Privacy](FreshHybrid.lean) replaces the joint draw, averages over the independent MAC key and simulates genuine tags locally. [Counter accounting](FreshView.lean) proves that every reachable encryption trace has distinct inputs and length at most σ. [Table equivalence](FreshTable.lean) identifies the uniform function with independent blocks in query order. The [adaptive bijection](FreshBlind.lean) gives equal output probabilities for the two hidden bits. Equal output blocks at different inputs remain possible.
2. [Integrity](FreshAudit.lean) replaces the joint draw separately and simulates encryption with a local stream key. A single tag oracle handles issuance and verification. Before the first fresh acceptance the simulator can follow rejection branches. [Finite counting](FreshIdeal.lean) bounds the probability of any fresh hit by v / 2⁵¹², allowing repeated guesses at one undisclosed input.
3. [Composition](FreshBounds.lean) compares live and rejecting decryption under the same master key. A change of the final guess requires a first fresh acceptance. Summing the two reductions charges D twice. The fair-bit and probability caps follow from the ranges of the experiments.

For at most h issues, v checks, σ encryption blocks, B framed bytes and T units of local work, the [simulator budget](FreshCost.lean) is

`setup + T + σ × block + (h + v) × record + B × byte`

The prices are symbolic upper charges. Setup includes derivation. The record charge covers initialization, schedule processing, lookup, finalization and tag handling. Every call consumes an interface step. Verification inputs count toward B, including repetitions. The simulators either reject or stop at first acceptance, so they need no successful decryption blocks. The real game can return plaintext. The cost formula applies to the reductions and gives no measured running time.

## Checked example

[The example](FreshExample.lean) uses two issues at counters 0 and 1 followed by an adaptive check at 2. Each record has one associated-data byte, a four-byte length, a 16-byte counter, a one-byte payload and an eight-byte suffix. The proof checks two blocks, 90 framed bytes, eight work units, fresh addressing and admissibility under both profiles.

The hypothetical values D = Sᵣ = F = 1/1000 give U + J = 4/1000 + 2⁻⁵¹², strictly below one half. This calculation illustrates the formula only. A separate [consistency witness](FreshProfiles.lean) admits all tests with unit gaps in every environment. It verifies that the hypotheses can hold on the nonempty example and supplies no small-gap estimate.

## Source and evidence

The [key](../Keys/README.md), [counter](../Counter/README.md) and [record](../Record/README.md) results are prerequisites. The [runner](run.py) checks their measured files, archived evidence and claim records. It verifies the reused name and request definitions, pad indexing lemma, and the nine imported support modules. Previous registered exports, example suites and qualification controls were excluded.

The [initialization](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L889-L1027), [scalar output](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L67-L185), [authenticated calls](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c#L1028-L1245), [cSHAKE](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4588-L4613), [KMAC](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c#L4693-L4719) and [independent reference](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/CSX/References/reference.py) are bound to the source revision. The [source reconciliation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/CSX/Design/RECONCILIATION.md) distinguishes the historical 40-round discussion from the two current instantiations.

One public Ubuntu 24.04 job checked the 29 clauses of the registered type with Lean 4.37.0 and warnings treated as errors. The job used the pinned Mathlib cache and built the selected imports. The axiom closure contains `propext`, `Classical.choice` and `Quot.sound`. The artifact matched SHA-256 `f4d2041aa8bbccb10cb7cc21786098dc2ae907a9265e9f122e64f3172d835528`. Review verified 71 internal hashes, 32 planned inputs and all 12 package revisions.

The result is an internal review of the Lean reduction with structural source correspondence. It makes no claim of compiled C equivalence, side-channel protection, quantified primitive strength, multi-user or quantum security, or independent certification. Retained-state continuation belongs to CSX-06.
