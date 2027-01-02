# How CSX uses Keccak for keys and authentication

**QSA-LEAN-16 · CSX-512/20 and CSX-512/40 · QRCS-CLIPS assurance report**

**Lean verified how the CSX security bounds apply when cSHAKE and KMAC share one Keccak permutation.** Splitting a uniform expansion into the cipher key and the KMAC key adds zero probability loss. The proof also shows that the round count alone cannot separate the keys. Numerical security estimates remain open for both profiles.

[Lean 4 reports](README.md) · [CSX design](CSX.md) · [Checked statements](#checked-statements) · [Assumptions](https://github.com/QRCS-CORP/QSC/blob/5acdf8b172bc7d9377343717dc8be69d466cc8c8/Assurance/Common/Toolchain/Lean4/CsxSecurity/assumptions.json) · [Evidence review](https://github.com/QRCS-CORP/QSC/blob/5acdf8b172bc7d9377343717dc8be69d466cc8c8/Assurance/Common/Toolchain/Lean4/CsxSecurity/Results/evidence-review.json)

## What this means for callers

Use one uniformly random 64-byte master key in a single profile and effective name domain. Applications supporting both round counts should keep separate master keys for them. Choose a unique starting nonce for each session and reserve disjoint counter ranges. Fix or independently authenticate the call order, lengths and checkpoint flags. Filter replays, verify all 64 tag bytes and keep plaintext private until the tag verifies.

A **fresh context** authenticates one nonempty finalized payload. A **retained context** continues from the state left by the preceding checkpoint. The first checkpoint and a matching fresh record produce identical tag bytes. Later checkpoints depend on the preceding calls. A guarantee for fresh records alone cannot justify continued use of the state.

## Why the two profiles can receive the same keys

The QSC cSHAKE512 request uses the master key, a 14-byte effective name and an empty customization string. Empty information selects `CSX512-KMAC512`. Otherwise CSX takes the first 14 supplied bytes and fills any unused positions with zeros. The 72-byte rate is a QSC extension.

For example, supplying the 14 ASCII bytes `CSX512-KMAC512` or the longer string `CSX512-KMAC512-extra` selects the same name. With the same master key, the two requests give exactly the same expansion under either round count. This also holds if one request uses 20 rounds and the other uses 40.

| Zero-based positions | Length | Use |
|---|---:|---|
| 0–63 | 64 bytes | Cipher key |
| 64–71 | 8 bytes | Skipped at the end of the first block |
| 72–135 | 64 bytes | KMAC key |

**Why the split adds zero loss.** Begin with a uniformly random 136-byte string and a spare pair of independent uniform 64-byte keys. Exchange the two selected ranges with the spare keys, leaving the eight skipped bytes untouched. Repeating the exchange restores the starting values. This preserves the number of equally likely outcomes, so every test of the extracted pair has exactly the same probability as a test of independent uniform keys.

The argument starts with a uniform string. Applying it to the actual cSHAKE response requires the derivation estimates below.

## How the proof follows a record

The fixed model uses the same 24-round Keccak-f[1600] transition for derivation, KMAC setup, absorption and finalization. A comparison replaces the transition for the operation under study with one uniformly sampled permutation of the 200-byte state. Every block and call in that test uses the same draw. Other locally simulated operations stay fixed. The proof assumes no independence between the cSHAKE and KMAC permutations.

The authenticated input includes the associated data framing, 16-byte entry counter and ciphertext. A checkpoint adds the updated cumulative byte count. KMAC absorbs the encoded 512-bit output length and applies final padding. The tag consists of the first 64 bytes of the resulting state. The retained model tracks all 200 state bytes, the pending buffer and the counter across the next call.

### What the observer can see

The observer may choose its next request after seeing a reply. The proof pairs outcomes of the sampled tag experiment and an ideal table while preserving the full probability distribution of each experiment. The table returns the same answer on a repeated input. Its addresses are complete fresh records or complete checkpoint histories, depending on the policy.

- **Issued tag.** Compare all bytes disclosed to the observer.
- **Submitted tag.** Compare whether the candidate matches each service’s tag. The observer receives only the decision.
- **First forgery.** Follow the rejection branch at each guess and exclude previously disclosed inputs from success. If the comparisons agree throughout, both audits agree on whether a fresh eligible submission succeeded.

The difference in success probabilities is at most the probability of a disagreement along this path. Each request counts against the budget. Each retained query pays for the events and authenticated bytes in its entire history, including shared prefixes that appear again.

## Which numerical estimates remain open

| Allowance | What the first term covers | What the second term covers |
|---|---|---|
| **D = ηD + δD** for both keys | ηD bounds the change in a joint-key test when fixed Keccak is replaced by the sampled permutation. | δD compares the sampled derivation with one uniform response before extracting the keys. |
| **F = ηF + δF** for fresh records | ηF bounds the change from fixed to sampled Keccak in a fresh tag test. | δF bounds the chance of disagreement with the ideal fresh-record table under a valid pairing. |
| **O = ηO + δO** for retained contexts | ηO bounds that change for a test on checkpoint histories. | δO bounds disagreement with the ideal history table, including branches with shared prefixes. |

**Sᵣ** covers the selected CSX keystream after feed-forward. It compares the keyed operation with a consistent random function from 128-bit counters to 128-byte blocks. This comparison permits equal outputs at distinct counters. Use **S₂₀** for CSX-512/20 and **S₄₀** for CSX-512/40. Each requires its own justification.

These six Keccak terms and one profile-specific keystream term are open for each profile. The estimates must cover the permitted classical observers, setup, simulation work, consumed blocks, issued tags, checks and authenticated bytes.

## How to read the bounds

Let **v** count all verification attempts, including repeats. The full-tag guessing contribution is **G = v / 2⁵¹²**. Privacy measures the observer’s advantage over a fair guess between equal-length alternatives. Forgery measures the probability of at least one eligible fresh acceptance.

| Property | Conditional upper bound |
|---|---|
| Privacy when every check is rejected, either policy | min(½, D + Sᵣ) |
| First fresh forgery in a new context | min(1, D + F + G) |
| Fresh authenticated encryption with permitted decryptions | min(½, 2D + Sᵣ + F + G) |
| First fresh forgery across retained checkpoints | min(1, D + O + G) |

The fresh authenticated-encryption argument uses the joint-key comparison once for privacy and once for integrity. This accounts for **2D**. The retained privacy guarantee applies only when checks are rejected. The separate forgery guarantee requires authorized prefixes and an unissued terminal checkpoint.

## Scope and evidence

Each experiment fixes one profile, master key domain and effective name. The observer has no separate access to the sampled permutation or its inverse. The result excludes joint cross-profile security, quantum queries, implementation leakage and privacy after a successful retained-state forgery. A 512-bit tag alone does not establish a security-bit rating.

The [CSX source](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c) and [Keccak source](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c) identify the baseline. Equivalence between the Lean definitions and compiled C requires separate evidence.

## Checked statements

Lean 4.37.0 checked 18 registered statements covering both authenticated CSX profiles. The 13 exact results hold throughout the stated models. The 5 conditional results require the specified hypotheses. Each statement ID opens its measured Lean source.

| Statement and source | Class | Result |
|---|---|---|
| [L16-01](https://github.com/QRCS-CORP/QSC/blob/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0/Assurance/Common/Toolchain/Lean4/CsxSecurity/CsxFamily.lean) | Exact | One shared transition recovers the integrated fixed CSX family. For a sampled permutation, the state representation preserves the image and inverse laws. |
| [L16-02](https://github.com/QRCS-CORP/QSC/blob/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0/Assurance/Common/Toolchain/Lean4/CsxSecurity/CsxFamily.lean) | Exact | Finalizing with the encoded tag length gives both the tag prefix and the complete post-finalization sponge state. |
| [L16-03](https://github.com/QRCS-CORP/QSC/blob/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0/Assurance/Common/Toolchain/Lean4/CsxSecurity/CsxFamily.lean) | Exact | A fresh tag uses the KMAC input formed from the selected key, the full record bytes and the bit length of the tag. |
| [L16-04](https://github.com/QRCS-CORP/QSC/blob/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0/Assurance/Common/Toolchain/Lean4/CsxSecurity/CsxFamily.lean) | Exact | Replay preserves the counter, pending bytes and all sponge lanes across checkpoints. The tag reads the resulting lane prefix. |
| [L16-05](https://github.com/QRCS-CORP/QSC/blob/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0/Assurance/Common/Toolchain/Lean4/CsxSecurity/CsxSlices.lean) | Exact | The key selection is injective and uses exactly the positions outside the eight-byte gap at offsets 64 through 71. |
| [L16-06](https://github.com/QRCS-CORP/QSC/blob/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0/Assurance/Common/Toolchain/Lean4/CsxSecurity/CsxSlices.lean) | Exact | One 136-byte expansion supplies both keys. For any shared transition, the same master and effective name give the same response across round counts. |
| [L16-07](https://github.com/QRCS-CORP/QSC/blob/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0/Assurance/Common/Toolchain/Lean4/CsxSecurity/CsxSlices.lean) | Exact | For a uniform whole response, extracting the two slices gives exactly the independent uniform key distribution. |
| [L16-08](https://github.com/QRCS-CORP/QSC/blob/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0/Assurance/Common/Toolchain/Lean4/CsxSecurity/CsxCheckpoint.lean) | Exact | The first complete retained history and its matching fresh record give the same tag bytes with the actual derived KMAC key. |
| [L16-09](https://github.com/QRCS-CORP/QSC/blob/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0/Assurance/Common/Toolchain/Lean4/CsxSecurity/CsxAuditPath.lean) | Exact | If disclosed tags and submitted-tag match decisions agree, both audits follow the same path and agree on fresh acceptance. |
| [L16-10](https://github.com/QRCS-CORP/QSC/blob/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0/Assurance/Common/Toolchain/Lean4/CsxSecurity/CsxAuditPath.lean) | Exact | The fresh audit respects the call and byte limits on every path, including repeated requests. |
| [L16-11](https://github.com/QRCS-CORP/QSC/blob/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0/Assurance/Common/Toolchain/Lean4/CsxSecurity/CsxAuditPath.lean) | Exact | The retained audit charges the events and bytes of each complete history, including replayed prefixes. |
| [L16-12](https://github.com/QRCS-CORP/QSC/blob/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0/Assurance/Common/Toolchain/Lean4/CsxSecurity/CsxAuditPath.lean) | Exact | For a pairing preserving both distributions, the acceptance gap is at most the probability of path disagreement. |
| [L16-13](https://github.com/QRCS-CORP/QSC/blob/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0/Assurance/Common/Toolchain/Lean4/CsxSecurity/CsxComparison.lean) | Exact | Both sample spaces have positive size. Reading the full expansion and using the joint key interface give the same sampled test. |
| [L16-14](https://github.com/QRCS-CORP/QSC/blob/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0/Assurance/Common/Toolchain/Lean4/CsxSecurity/CsxComparison.lean) | Conditional | The two derivation estimates suffice for the joint-key comparison, with no additional probability loss for key extraction. |
| [L16-15](https://github.com/QRCS-CORP/QSC/blob/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0/Assurance/Common/Toolchain/Lean4/CsxSecurity/CsxComparison.lean) | Conditional | The fixed-to-sampled estimate and the bound on path disagreement suffice for the selected tag comparison. |
| [L16-16](https://github.com/QRCS-CORP/QSC/blob/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0/Assurance/Common/Toolchain/Lean4/CsxSecurity/CsxReduction.lean) | Conditional | The new estimates supply the primitive premises of the original fresh and retained CSX security proofs. |
| [L16-17](https://github.com/QRCS-CORP/QSC/blob/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0/Assurance/Common/Toolchain/Lean4/CsxSecurity/CsxReduction.lean) | Conditional | The fixed family satisfies the conditional privacy, forgery and authenticated-encryption bounds for fresh contexts. |
| [L16-18](https://github.com/QRCS-CORP/QSC/blob/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0/Assurance/Common/Toolchain/Lean4/CsxSecurity/CsxReduction.lean) | Conditional | The fixed family satisfies the conditional rejection-path privacy and first-forgery bounds across retained histories. |

## Verification and retention

QRCS used the public QSC Ubuntu 24.04 x86-64 runner. The [registered plan](https://github.com/QRCS-CORP/QSC/blob/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0/Assurance/Common/Toolchain/Lean4/CsxSecurity/plan.json) at [revision 3ec4d858](https://github.com/QRCS-CORP/QSC/commit/3ec4d8588eb70f7f4fba8400a9d6bbc9ea76e6c0) identifies 18 propositions and 28 retained inputs. The successful job built 93 dependency modules and 6 new model modules. Each new declaration has a separate type and logical dependency report. No completed declaration check or toolchain qualification control ran again.

| Run | Outcome | Original archive | Verified member hashes |
|---|---|---|---:|
| [53220647482](https://github.com/QRCS-CORP/QSC/actions/runs/53220647482) | Success | [18434162873](https://github.com/QRCS-CORP/QSC/blob/5acdf8b172bc7d9377343717dc8be69d466cc8c8/Assurance/Common/Toolchain/Lean4/CsxSecurity/Results/QSA-LEAN-16_18434162873.zip) | 153 |

The internal review matched the run, job, commit, toolchain, archive digest, member hashes and registered theorem types. The accepted declarations use only the permitted logical foundations. The earlier CSX and Keccak evidence remains unchanged.

[Review and member digests](https://github.com/QRCS-CORP/QSC/blob/5acdf8b172bc7d9377343717dc8be69d466cc8c8/Assurance/Common/Toolchain/Lean4/CsxSecurity/Results/evidence-review.json) · [Archive checksums](https://github.com/QRCS-CORP/QSC/blob/5acdf8b172bc7d9377343717dc8be69d466cc8c8/Assurance/Common/Toolchain/Lean4/CsxSecurity/Results/SHA256SUMS) · [Qualified toolchain](https://github.com/QRCS-CORP/QSC/blob/7fd19048968815942a47b6ec81e2302c40c5cdc4/Assurance/Common/Toolchain/Lean4/Results/qualification-review.json) · [Prior integration](https://github.com/QRCS-CORP/QSC/blob/7fd19048968815942a47b6ec81e2302c40c5cdc4/Assurance/Common/Toolchain/Lean4/Integration/README.md) · [Shared permutation](https://github.com/QRCS-CORP/QSC/blob/7fd19048968815942a47b6ec81e2302c40c5cdc4/Assurance/Common/Toolchain/Lean4/KeccakSecurity/PermutationLaw.lean)

## Reading the result alongside the native evidence

This group contains thirteen exact and five conditional statements. The implementation record identifies the tested CSX profiles and their observed outcomes. See the [declaration and run index](Evidence.md#csx-shared-function-security) and the [implementation catalogue](../README.md#component-reports). The counts above cover the mathematical review only.
