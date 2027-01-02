# How RCS uses Keccak for keys and authentication

**QSA-LEAN-15 · Four authenticated RCS profiles · QRCS-CLIPS assurance report**

**Lean verified how the RCS security bounds apply when cSHAKE and KMAC share Keccak.** A uniform expansion gives independent round keys and a KMAC key with zero additional loss from splitting the bytes. The fixed construction still needs numerical estimates for derivation, authentication and the RCS block transform. This proof establishes no security-bit rating.

[Lean 4 reports](README.md) · [RCS design](RCS.md) · [Checked statements](#checked-statements) · [Assumptions](https://github.com/QRCS-CORP/QSC/blob/7fd19048968815942a47b6ec81e2302c40c5cdc4/Assurance/Common/Toolchain/Lean4/RcsSecurity/assumptions.json) · [Evidence review](https://github.com/QRCS-CORP/QSC/blob/7fd19048968815942a47b6ec81e2302c40c5cdc4/Assurance/Common/Toolchain/Lean4/RcsSecurity/Results/evidence-review.json)

## What a caller must preserve

Choose one profile and one public customization for a uniformly random secret master key. Use a distinct starting nonce for every session, reserve disjoint counter ranges and keep the order, lengths and checkpoint flags of all calls fixed or independently authenticated. Verify the full tag, filter replays and withhold plaintext until the checkpoint verifies. Give each live context one owner and prevent rollback.

A **fresh context** starts a new keyed authentication state for each record. A **retained context** carries the state left by a successful checkpoint into the next record. The first checkpoint gives the same tag bytes as a matching fresh record. Later checkpoints depend on the preceding calls, including their finalization boundaries. Use the retained-history estimate whenever a context continues.

## Which bytes supply the two keys

cSHAKE produces one stream. The round schedule starts at byte zero. RCS finishes reading the last schedule block before taking the KMAC key from the next block. Positions in this table start at zero and both endpoints are included.

| Profile | Rate in bytes | Round-key bytes | Skipped bytes | KMAC key bytes | Response through the key |
|---|---:|---|---:|---|---:|
| RCS-256/14 | 136 | 0–479 | 64 | 544–575 | 576 bytes |
| RCS-256/22 | 136 | 0–735 | 80 | 816–847 | 848 bytes |
| RCS-512/21 | 72 | 0–703 | 16 | 720–783 | 784 bytes |
| RCS-512/30 | 72 | 0–991 | 16 | 1,008–1,071 | 1,072 bytes |

The 72-byte rate uses QSC’s extended parameters. The response length shown is the shortest prefix containing both slices. The implementation can squeeze whole blocks and discard the unused tail.

**Why the split adds zero loss.** Consider RCS-256/14. Start with a uniformly random 576-byte string and an independent spare set of 480 schedule bytes and 32 KMAC key bytes. Exchange the two selected ranges with the spare bytes. The 64 skipped bytes stay in place. Performing the exchange again restores the original values, so it preserves the number of equally likely outcomes. The selected pair therefore has exactly the distribution of the spare pair. Lean checked this for every profile and every test of the two keys together.

This argument starts with a uniform response. It leaves open how closely the actual cSHAKE expansion approximates that experiment.

## What changes in the comparison

The fixed RCS model uses the same 24-round Keccak-f[1600] transition for key expansion, KMAC initialization, every authenticated byte and each finalization. A comparison can replace the operation under study with one using a uniformly chosen permutation of the 200-byte state. That choice stays fixed throughout the test. Other operations simulated by the observer keep their fixed definitions. The proof requires no assumption that cSHAKE and KMAC have independent permutations.

For a fresh record the tag covers the framed record bytes and uses the full requested tag length in bits. In a retained context the proof tracks the counter, the pending bytes and all 200 bytes of state across the calls. Finalization returns a tag prefix and preserves the state needed by the next call.

### How the proof handles adaptive checks

An observer can choose its next request after seeing an issued tag. To compare two tag services, pair outcomes so that each service retains its full probability distribution. The ideal service uses one stable table indexed by complete fresh inputs or by complete checkpoint histories, as applicable.

1. For an issued tag, compare every disclosed byte.
2. For a submitted tag, compare whether the candidate matches each service’s tag. The observer does not receive the correct tag.
3. Follow the rejection branch at every guess. Exclude previously disclosed inputs from the success event. If all comparisons agree, both audits follow the same path and agree on whether any new eligible submission succeeded.

The difference in success probabilities is at most the probability of a disagreement along that path. The proof charges repeated requests. A retained request pays for all events and authenticated bytes in the history it names, including prefixes already used in earlier requests.

## Which estimates remain open

Each quantity below is a probability allowance for a defined class of observers and a stated workload. The workload must cover key setup, local simulation, block calls, issued tags, verification attempts and authenticated data.

| Allowance | First comparison | Second comparison |
|---|---|---|
| **D = ηD + δD** for joint derivation | ηD bounds the change in a joint-key test from fixed Keccak to the sampled permutation. | δD compares that sampled expansion with one uniform response before key extraction. |
| **F = ηF + δF** for fresh tags | ηF bounds the change in the fresh tag test from fixed Keccak to the sampled permutation. | δF bounds the probability of disagreement with the ideal fresh table under a valid pairing. |
| **O = ηO + δO** for retained tags | ηO bounds the change in the checkpoint test from fixed Keccak to the sampled permutation. | δO bounds disagreement with the ideal history table, including branches that share a prefix. |

**P** is a separate allowance for replacing the keyed RCS block operation with a uniform permutation of 256-bit blocks on the permitted distinct-counter requests. Across the two policies there are seven open numerical estimates. A particular bound uses only the terms shown below.

## How to read the resulting bounds

Let **σ** count encryption blocks, **v** count verification attempts and **t** be the full tag length in bits, either 256 or 512. The earlier RCS proofs supply **S = σ(σ − 1) / 2²⁵⁷** for the change to independent block sampling and **G = v / 2ᵗ** for tag guessing.

| Property | Conditional upper bound |
|---|---|
| Privacy when every check is rejected, either policy | min(½, D + P + S) |
| First fresh forgery in a new context | min(1, D + F + G) |
| Fresh authenticated encryption with permitted decryptions | min(½, 2D + P + F + S + G) |
| First fresh forgery across retained checkpoints | min(1, D + O + G) |

Privacy measures the observer’s advantage over a fair guess between equal-length alternatives. Forgery measures the probability of at least one eligible fresh acceptance. Fresh authenticated encryption combines a privacy argument with an integrity argument. Both use the joint-key comparison, which accounts for **2D**. The retained privacy result covers the rejecting path only. The proof makes no retained privacy claim after a successful forgery.

## Scope and evidence

The result applies to a finite classical observer, one master and one profile per experiment. The observer has no separate access to the sampled permutation or its inverse. Cross-profile key reuse, quantum queries and implementation leakage are outside the claim. The [RCS source](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c) and [Keccak source](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c) identify the baseline. Equivalence to compiled C requires separate evidence.

## Checked statements

Lean 4.37.0 checked 18 registered statements covering the four authenticated RCS profiles. The 13 exact results hold throughout the stated models. The 5 conditional results require the specified hypotheses. Each statement ID opens its measured Lean source.

| Statement and source | Class | Result |
|---|---|---|
| [L15-01](https://github.com/QRCS-CORP/QSC/blob/0e9609be03515411becf331cf9b3835946bdb0c5/Assurance/Common/Toolchain/Lean4/RcsSecurity/RcsFamily.lean) | Exact | One shared transition recovers the integrated fixed RCS family. For a sampled permutation, the state representation preserves the image and inverse laws. |
| [L15-02](https://github.com/QRCS-CORP/QSC/blob/0e9609be03515411becf331cf9b3835946bdb0c5/Assurance/Common/Toolchain/Lean4/RcsSecurity/RcsFamily.lean) | Exact | Finalizing with the encoded tag length gives both the tag prefix and the complete post-finalization sponge state. |
| [L15-03](https://github.com/QRCS-CORP/QSC/blob/0e9609be03515411becf331cf9b3835946bdb0c5/Assurance/Common/Toolchain/Lean4/RcsSecurity/RcsFamily.lean) | Exact | A fresh tag uses the KMAC input formed from the selected key, the full record bytes and the bit length of the tag. |
| [L15-04](https://github.com/QRCS-CORP/QSC/blob/0e9609be03515411becf331cf9b3835946bdb0c5/Assurance/Common/Toolchain/Lean4/RcsSecurity/RcsFamily.lean) | Exact | Replay preserves the counter, pending bytes and all sponge lanes across checkpoints. The tag reads the resulting lane prefix. |
| [L15-05](https://github.com/QRCS-CORP/QSC/blob/0e9609be03515411becf331cf9b3835946bdb0c5/Assurance/Common/Toolchain/Lean4/RcsSecurity/RcsSlices.lean) | Exact | Every round-key byte and every KMAC key byte uses a distinct position in the expansion. |
| [L15-06](https://github.com/QRCS-CORP/QSC/blob/0e9609be03515411becf331cf9b3835946bdb0c5/Assurance/Common/Toolchain/Lean4/RcsSecurity/RcsSlices.lean) | Exact | All key bytes come from one finite cSHAKE response that includes the skipped bytes before the KMAC key. |
| [L15-07](https://github.com/QRCS-CORP/QSC/blob/0e9609be03515411becf331cf9b3835946bdb0c5/Assurance/Common/Toolchain/Lean4/RcsSecurity/RcsSlices.lean) | Exact | For a uniform whole response, extracting the two slices gives exactly the independent uniform key distribution. |
| [L15-08](https://github.com/QRCS-CORP/QSC/blob/0e9609be03515411becf331cf9b3835946bdb0c5/Assurance/Common/Toolchain/Lean4/RcsSecurity/RcsCheckpoint.lean) | Exact | The first complete retained history and its matching fresh record give the same tag bytes with the actual derived KMAC key. |
| [L15-09](https://github.com/QRCS-CORP/QSC/blob/0e9609be03515411becf331cf9b3835946bdb0c5/Assurance/Common/Toolchain/Lean4/RcsSecurity/RcsAuditPath.lean) | Exact | If disclosed tags and submitted-tag match decisions agree, both audits follow the same path and agree on fresh acceptance. |
| [L15-10](https://github.com/QRCS-CORP/QSC/blob/0e9609be03515411becf331cf9b3835946bdb0c5/Assurance/Common/Toolchain/Lean4/RcsSecurity/RcsAuditPath.lean) | Exact | The fresh audit respects the call and byte limits on every path, including repeated requests. |
| [L15-11](https://github.com/QRCS-CORP/QSC/blob/0e9609be03515411becf331cf9b3835946bdb0c5/Assurance/Common/Toolchain/Lean4/RcsSecurity/RcsAuditPath.lean) | Exact | The retained audit charges the events and bytes of each complete history, including replayed prefixes. |
| [L15-12](https://github.com/QRCS-CORP/QSC/blob/0e9609be03515411becf331cf9b3835946bdb0c5/Assurance/Common/Toolchain/Lean4/RcsSecurity/RcsAuditPath.lean) | Exact | For a pairing preserving both distributions, the acceptance gap is at most the probability of path disagreement. |
| [L15-13](https://github.com/QRCS-CORP/QSC/blob/0e9609be03515411becf331cf9b3835946bdb0c5/Assurance/Common/Toolchain/Lean4/RcsSecurity/RcsComparison.lean) | Exact | The finite samples have positive size. Reading the full expansion and using the joint key interface give the same sampled test. |
| [L15-14](https://github.com/QRCS-CORP/QSC/blob/0e9609be03515411becf331cf9b3835946bdb0c5/Assurance/Common/Toolchain/Lean4/RcsSecurity/RcsComparison.lean) | Conditional | The two derivation estimates suffice for the joint-key comparison, with no additional probability loss for key extraction. |
| [L15-15](https://github.com/QRCS-CORP/QSC/blob/0e9609be03515411becf331cf9b3835946bdb0c5/Assurance/Common/Toolchain/Lean4/RcsSecurity/RcsComparison.lean) | Conditional | The fixed-to-sampled estimate and the bound on path disagreement suffice for the selected tag comparison. |
| [L15-16](https://github.com/QRCS-CORP/QSC/blob/0e9609be03515411becf331cf9b3835946bdb0c5/Assurance/Common/Toolchain/Lean4/RcsSecurity/RcsReduction.lean) | Conditional | The new estimates supply the primitive premises of the original fresh and retained RCS security proofs. |
| [L15-17](https://github.com/QRCS-CORP/QSC/blob/0e9609be03515411becf331cf9b3835946bdb0c5/Assurance/Common/Toolchain/Lean4/RcsSecurity/RcsReduction.lean) | Conditional | The fixed family satisfies the conditional privacy, forgery and authenticated-encryption bounds for fresh contexts. |
| [L15-18](https://github.com/QRCS-CORP/QSC/blob/0e9609be03515411becf331cf9b3835946bdb0c5/Assurance/Common/Toolchain/Lean4/RcsSecurity/RcsReduction.lean) | Conditional | The fixed family satisfies the conditional rejection-path privacy and first-forgery bounds across retained histories. |

## Verification and retention

QRCS used the public QSC Ubuntu 24.04 x86-64 runner. The [registered plan](https://github.com/QRCS-CORP/QSC/blob/0e9609be03515411becf331cf9b3835946bdb0c5/Assurance/Common/Toolchain/Lean4/RcsSecurity/plan.json) at [revision 0e9609be](https://github.com/QRCS-CORP/QSC/commit/0e9609be03515411becf331cf9b3835946bdb0c5) identifies 18 propositions and 28 retained inputs. The successful job built 109 dependency modules and 6 new model modules. Each new declaration has a separate type and logical dependency report. No completed declaration check or toolchain qualification control ran again.

| Run | Outcome | Original archive | Verified member hashes |
|---|---|---|---:|
| [53217562028](https://github.com/QRCS-CORP/QSC/actions/runs/53217562028) | Failure | [18432632186](https://github.com/QRCS-CORP/QSC/blob/7fd19048968815942a47b6ec81e2302c40c5cdc4/Assurance/Common/Toolchain/Lean4/RcsSecurity/Results/QSA-LEAN-15_18432632186.zip) | 149 |
| [53217959409](https://github.com/QRCS-CORP/QSC/actions/runs/53217959409) | Success | [18431529253](https://github.com/QRCS-CORP/QSC/blob/7fd19048968815942a47b6ec81e2302c40c5cdc4/Assurance/Common/Toolchain/Lean4/RcsSecurity/Results/QSA-LEAN-15_18431529253.zip) | 169 |

The first build stopped in the key-slice proof. Lean needed an explicit equality between two expressions for the same indexed byte and explicit types for the two constant averages. The dependent modules could not load until that proof compiled. No registered check ran in that build. The corrections preserved the frozen propositions, classifications and assumptions. The original archive is retained above.

The internal review matched the run, job, commit, toolchain, archive digest, member hashes and registered theorem types. The accepted declarations use only the permitted logical foundations. The earlier RCS and Keccak evidence remains unchanged.

[Review and member digests](https://github.com/QRCS-CORP/QSC/blob/7fd19048968815942a47b6ec81e2302c40c5cdc4/Assurance/Common/Toolchain/Lean4/RcsSecurity/Results/evidence-review.json) · [Archive checksums](https://github.com/QRCS-CORP/QSC/blob/7fd19048968815942a47b6ec81e2302c40c5cdc4/Assurance/Common/Toolchain/Lean4/RcsSecurity/Results/SHA256SUMS) · [Qualified toolchain](https://github.com/QRCS-CORP/QSC/blob/a323af2cd37147e65c5edb9b07bd934aa48469dc/Assurance/Common/Toolchain/Lean4/Results/qualification-review.json) · [Prior integration](https://github.com/QRCS-CORP/QSC/blob/a323af2cd37147e65c5edb9b07bd934aa48469dc/Assurance/Common/Toolchain/Lean4/Integration/README.md) · [Shared permutation](https://github.com/QRCS-CORP/QSC/blob/a323af2cd37147e65c5edb9b07bd934aa48469dc/Assurance/Common/Toolchain/Lean4/KeccakSecurity/PermutationLaw.lean)

## Reading the result alongside the native evidence

This group contains thirteen exact and five conditional statements. The implementation record identifies which RCS builds exercised the record operations. See the [declaration and run index](Evidence.md#rcs-shared-function-security) and the [implementation catalogue](../README.md#component-reports). The counts above cover the mathematical review only.
