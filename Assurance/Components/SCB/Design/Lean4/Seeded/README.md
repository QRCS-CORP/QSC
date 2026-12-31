# SCB-05 · Conditional seeded-output security

**Checked conditional · 2026-12-30 Eastern · QSA-LEAN-02 · QRCS-LEAN-1.0**

[Lean theorem](SeededOutput.lean) · [Type check](Verify.lean) · [Plan](plan.json) · [Measured commit](https://github.com/QRCS-CORP/QSC/commit/a0ff0e9dfefaf5fa173b742e53b70ebbaba8c020) · [Public run 52896582337](https://github.com/QRCS-CORP/QSC/actions/runs/52896582337) · [Job 163761089882](https://github.com/QRCS-CORP/QSC/actions/runs/52896582337/job/163761089882) · [Evidence review](Results/evidence-review.json) · [Retained archive](Results/QSA-LEAN-02_SCB-05_18301029884.zip)

## Result

For one successful fresh SCB generation, the observer receives either the requested n bytes or an independent uniform n-byte string. In the ideal model below, for every admitted observer the absolute difference between the probabilities of accepting in the two experiments satisfies

**Adv ≤ min(1, (kq + k(k − 1)/2) / 2^(8w)), where k = c + 2.**

Here c counts CPU passes, w is the key width in bytes and q bounds the total number of public calls. The k hidden words are the seed, the initial derived key and the c proposed pass keys. The first term covers projected public matches. The second covers all unordered pairs of hidden positions, conservatively including seed-key coincidences. The expression stays valid when it reaches one.

| Profile | Seed and active key | Rate | Number of possible words |
|---|---:|---:|---:|
| SCB-256 | 32 bytes | 136 bytes | 2^256 |
| SCB-512 | 64 bytes | 72 bytes, QSC extension | 2^512 |

## Experiments and assumptions

Fix the profile, personalization, host width, c in 1–1000, memory m in 1–128 MiB and requested length n in 1–SIZE_MAX. Personalization length in bits must fit the host. The observer knows all public data. The experiment assumes one uniformly random secret seed, fresh state and successful allocation throughout. There is no failure signal or state-dependent selection of successful samples. The [SCB-04 result](../Generation/README.md) separately covers allocation failures.

The [real game](SeedRun.lean) uses SCB's encoded inputs with ideal primitives. A fresh typed input gets an independent uniform row. Every repetition reads the original row and discards the unused proposal. Private assignments persist during the observer's public calls. The [comparison game](SeedSpace.lean) gives the observer the prefix of an independent uniform row and starts the public oracle with an empty table. That game never consults the hidden words.

The [observer](SeedOracle.lean) selects a strategy uniformly from any nonempty finite list, allowing repetitions and deterministic choices. The strategy sees the challenge and branches on the bytes returned by each query. With the public parameters fixed it can defer use of the challenge to model calls made before seeing it. The only release is one challenge. The observer cannot see private calls, table contents, timing or the other random tapes.

Each public call names a domain, an encoded input and a requested length. It costs one query plus the encoded input and requested reply bytes against a separate total byte cap D. Repetitions count. SHA3 replies are at most w bytes. A request exceeding either cap or the digest width rejects without a reply. The observer may stop at any time. The proof bounds both executed traces by q calls and D bytes. There is no running-time assumption and no computational reduction to an external primitive.

## Correspondence to SCB

The [address definitions](SeedAddress.lean) use the [frozen source](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c), [reference](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/SCB/References/reference.py), [specification](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/scb_specification.pdf) and the retained exact models. Correspondence to C is manually reviewed. The primitive idealizations are definitions of the two experiments. Lean introduces no axiom for concrete primitive security.

| Use | Address and response | Projection of a public call |
|---|---|---|
| [Initialization](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c#L144-L192) | [SCB v1.d name and personalization](../State/Transcript.lean), aligned header, seed and domain 04 padding. Read w bytes. | Skip the fixed aligned header, then take w bytes. |
| [Fill](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c#L86-L116) | SHAKE on the active key with domain 1f. Read 64 bytes at each full rate stride. | Take the leading w bytes. |
| [Per-pass digest](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c#L224-L238) | SHA3 domain 06 over the active key followed by the ordered [LE64 pairs and post-write snapshots](../Generation/GenFill.lean). Commit w bytes. | Take the leading w bytes. |
| [Final expansion](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/scb.c#L245-L261) | SHAKE on the final active key with domain 1f. Read n bytes. | Take the leading w bytes. |

The empty-name fill and the final expansion have the same SHAKE address for the same key. Neither role nor return length is part of the address. The workspace starts at zero once and passes between iterations. With L = 16,384m lines, each fill reads L full rate blocks. The digest includes a full workspace snapshot after each 4096th write. The private schedule uses one initialization, c fill streams, c digests and one final expansion. The number of private calls is 2c + 2, independent of q.

## Why the bound holds

1. [Words](SeedWords.lean), [draws](SeedCount.lean) and [tape sizes](SeedTapes.lean) define exact finite products with replacement. Each XOF row spans R = max(w, n, L × rate, D) bytes. This suffices even for repeated requests of different sizes. The independent w-byte named prefix and its R − w byte suffix enumerate exactly all R-byte rows. Each n-byte challenge occurs with the same multiplicity 256^(R − n). [Length](SeedLength.lean) proves the real output has n bytes even when an input repeats.
2. Fix the observer coins, proposed public replies, challenge row, named suffix and fill proposals. The ideal trace now fixes at most q candidate words independently of the hidden draws. A matching internal address necessarily projects to its corresponding hidden word. Short or unrelated encodings can only make this count more conservative.
3. Count a tape as exceptional if a hidden value occurs among those candidates or if any two hidden proposals coincide. The [finite count](SeedCount.lean) bounds the fraction by (kq + k(k − 1)/2) / 2^(8w). Distinctness is established outside this event. The real experiment itself permits repeats.
4. On every other tape the [private execution](SeedRun.lean) uses a fresh final SHAKE row and leaves all addresses in the ideal trace unassigned. The two challenges are identical. [Induction over replies](SeedView.lean) preserves the observer's branch choices, query trace and verdict, including repeated calls. The stored view is the query list and verdict.
5. [Acceptance counts](SeedMass.lean) and the [joint bound](SeedBound.lean) sum over tapes with multiplicity. Lean proves positive total mass and compares the absolute count gap times the word population to total mass times the smaller of the loss and the population. This gives the displayed probability bound without rounding. It uses the same observer in both games and adds no public queries.

[Proposition 3](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/scb_formal.pdf) gives q / 2^(8w) for a single hidden-value estimate. SCB-05 proves the conservative joint expression above. It leaves the sharper estimate and the paper's inversion statement unclaimed.

## Boundary cases

Lean proves that both profiles admit a 64-bit host, empty personalization, c = 1000, m = 128 MiB, n = 64, q = 2^32 and D = 2^48. A singleton list containing a strategy that stops immediately is legal. An observer may also request one byte at a padded SHAKE input and later request two bytes at that same input. Both calls are charged and the first byte is preserved.

At those maxima k = 1002 and the numerator is 4,303,557,732,093, including 501,501 pairs. For **all** admitted settings with q ≤ 2^32, Lean proves the numerator is below 2^42. The resulting ceilings are below 2^−214 and 2^−470 for the two profiles respectively. These are ideal-game bounds only. At q = 0 the conservative pair term remains. Large budgets can produce the trivial cap of one.

## Acceptance and retention

One GitHub-hosted Ubuntu 24.04 job checked the registered type in Lean 4.37.0 on attempt 1. The import closure included 16 supporting modules matched to [SCB-04](https://github.com/QRCS-CORP/QSC/actions/runs/52894062236) and 13 new modules including the type checker. The proof uses bundled Std. The workflow verified 12 package pins, reused [qualification](https://github.com/QRCS-CORP/QSC/actions/runs/52838402273) and executed no prior export or shared control. The dependency report contains only `propext`, `Classical.choice` and `Quot.sound`.

The review matched the commit, job, step logs, all 31 registered input hashes and all 69 internal checksums across 70 archive members. Artifact [18301029884](https://github.com/QRCS-CORP/QSC/actions/runs/52896582337/artifacts/18301029884) has SHA-256 `40385ecd7b08d30db15b6c8ec73cbe9a555352c9ddb032f7d88ab3523f69dcd1`. The archive in this directory preserves the original bytes independently of Actions retention.

Codex performed the internal proof and evidence review on 2026-12-30 Eastern. A second internal Codex reviewer who did not author the modules reviewed the registered statement, ideal model, coupling, loss and limits. No material discrepancy remains for the frozen objective. This completes the five SCB design objectives within QRCS-LEAN-1.0. The review is internal and confers no independent certification or external publication approval.

The result excludes low-entropy or reused seeds, arbitrary updates, state exposure, multiple outputs or users, quantum queries, side channels, entropy creation and memory hardness. It does not establish concrete Keccak security, compiled C equivalence or a security-bit rating.
