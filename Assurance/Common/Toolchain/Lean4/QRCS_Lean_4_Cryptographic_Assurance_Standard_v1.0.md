# QRCS Lean 4 Cryptographic Assurance Standard

**QRCS-LEAN-1.0 · 30 December 2026 · QSA-LEAN-00**

QRCS Corporation · QSC design assurance · Controlled scope, revision 1

## 1. Purpose and authority

This standard defines the mathematical claims QRCS will check for QMAC, SCB, RCS and CSX. A claim attaches to a specific statement, source profile, model, set of premises and proof. The scope freeze records the questions. An execution record supplies the answers.

The source baseline is [QRCS-CORP/QSC at 58fcb80](https://github.com/QRCS-CORP/QSC/tree/58fcb80c538a777565c114372eb74ced3dc500fe). The controlling engineering reference is QSC Master Assurance Roadmap QSA-INF-03, sections 01, 07–10 and 14. The four component assignments remain QSA-05C, QSA-05B, QSA-04 and QSA-05A. John G. Underhill is the author of the underlying designs and papers. This edition leaves the papers and prior campaign dispositions unchanged.

| Work package | Construction | Exact objectives | Conditional objectives |
|---|---|---|---|
| QSA-LEAN-01 | QMAC | QMAC-01 to 04 | QMAC-05 |
| QSA-LEAN-02 | SCB | SCB-01 to 04 | SCB-05 |
| QSA-LEAN-03 | RCS | RCS-01 to 04 | RCS-05 and 06 |
| QSA-LEAN-04 | CSX | CSX-01 to 04 | CSX-05 and 06 |

All 22 objectives are required for this edition. At freeze, all are unproved. The seven shared toolchain controls are counted separately. Component work begins with QMAC after the toolchain passes. This edition authorizes no production, ABI, dependency, original test, license or build-system changes.

## 2. What a result means

**Exact.** The checked theorem must establish the specified equality, invariant or finite probability bound for every input in its declared mathematical domain. Record all preconditions in the type or its definitions. A finite uniformity theorem is an exact statement about its defined distribution.

**Conditional.** A reduction must state its experiments, adversary interface, explicit hypotheses, resources and quantitative conclusion. The theorem proves the implication. Every unproved primitive-security premise stays visible in the reported result. Use explicit theorem arguments for these premises. A new Lean axiom cannot stand in for them.

**Implementation correspondence.** For each model, map the representation, lengths, byte order, state transitions, configuration guards and rejection behavior to a source commit, paths, functions and existing independent reference. Label a manual mapping as reviewed correspondence. A C equivalence claim requires a separate checked refinement covering the applicable C semantics. Existing vectors, bounded checks, timing observations and binary reviews retain their original scope.

**Boundaries.** This edition covers classical single-key or single-seed experiments, with a separate instantiation for each listed profile. It claims no security-bit rating, quantum or multi-user reduction, component certification, independent audit, compiler correctness or side-channel guarantee. Resource equations count work by the specified algorithm. They give no universal lower bound on the resources another implementation would need.

## 3. How to register and accept a proof

1. **Identify the statement.** Use the frozen ID and qualified declaration name. Before measuring a proof, record the full Lean type, model and imports at an immutable revision. Bind a separate type-checking file to the expected proposition. A declaration name alone cannot establish that the intended proposition was proved.
2. **Check the model.** Reconcile the source, specification, formal paper and evidence. Document any difference and the affected profile. Exhibit admitted inputs for each profile and witnesses for relevant branches, including failures, endpoints and nontrivial histories. Exclude contradictory hypotheses and premises that imply the desired result by definition.
3. **Define the security experiment.** State the public data and secrets, distributions, freshness and replay rules, allowed queries, failure and release behavior, advantage convention and each length, time or query bound. Express every loss term and reduction overhead. Exhibit a legal parameter choice for which the bound is informative. Record shared-oracle consistency and excluded cases.
4. **Check every export.** Build all required source modules from the measured revision on a qualified runner. Check each export against its registered type, covering all profiles. Record its dependency closure using Lean's axiom report. Reject missing, duplicate, omitted, mis-typed or weakened targets, proof holes, unapproved axioms and unreviewed diagnostics. Helper lemmas do not increase the objective count.
5. **Review and retain.** Review the proof statement, definitions, assumptions, build evidence and limits together. Record reviewer identity or role, date, degree of independence and unresolved discrepancies. A second internal review must be labeled as such. Keep technical acceptance and authorization for public research claims separate.

Use **unproved**, **blocked**, **checked exact**, **checked conditional** or **held for review** in the live claim record. Preserve the original freeze. A checked status requires all prerequisites, profiles and statement checks for that ID. Report partial progress by profile without advancing the whole ID. Every required ID must be checked for component acceptance. An explicit decision to accept a narrower scope must enumerate what remains open.

## 4. Shared proof environment

Use the QSA-LEAN-00 manifest with Lean 4.37.0 and its bundled Lake on GitHub-hosted Ubuntu 24.04 x86-64. The runner verifies the compiler download by SHA-256, the upstream VCVio revision and all 12 Lake dependency revisions. It builds the selected Mathlib and VCVio imports with their dependencies. The VCVio sampler control exercises the support of a finite uniform sampler. Its scope excludes unrelated VCVio modules and the quantitative reductions still to be developed.

| Control | Required observation |
|---|---|
| L00-01 | A universal arithmetic bound elaborates with the Lean arithmetic tactic. |
| L00-02 | Mathlib supplies the theorem that 2 is prime. |
| L00-03 | VCVio establishes full support for a finite sampler at every natural size parameter. |
| L00-04 | Lean rejects an invalid equality at the intended proof step. |
| L00-05 | The axiom audit detects a transitive placeholder dependency. |
| L00-06 | The same audit detects a transitive user-defined axiom. |
| L00-07 | The audit rejects an expected declaration missing from the report. |

The allowed logical axioms are *propext*, *Classical.choice* and *Quot.sound*. Any other dependency, including *sorryAx* or an additional native-evaluation axiom, prevents acceptance. Negative fixtures live outside the component import graph. They have deliberately invalid or inadmissible content and must be inspected for the intended diagnostic.

The trust base includes the pinned Lean kernel and compiler distribution, its runtime, imported artifacts, the runner, the evidence checker and review of the model. The Mathlib cache accelerates dependency builds. Record its use. This procedure makes no independent bootstrap or third-party kernel replay claim.

**Qualification gate.** Require all seven expected observations on the pinned stack, successful artifact upload, matching run and commit, intact checksums and review of logs. A timeout, absent evidence, install failure, unsupported worker or wrong diagnostic leaves the affected capability open. Reuse compatible results. Recheck changed tooling or a new dependency only to the extent needed to re-establish coverage.

## 5. Evidence, retention and change control

Keep the frozen inventory and objectives under Assurance/Common/Toolchain/Lean4. Preserve the immutable source commit, release digest, action and package revisions, host identity, control sources, exact commands, underlying diagnostics, results and archive hash. Check member digests against the downloaded artifact before accepting it. Retain the archive outside the expiring Actions store.

For each component retain a design claim record separately from implementation results. Each row includes ID, profile, declaration, complete type, model and source hashes, assumptions, prerequisite IDs, status, job and artifact IDs, axiom list, quantitative bound where applicable, review and residual limitations. Reuse an existing artifact only after confirming identity, configuration and relevance. The same theorem may support several profiles through explicit checked instantiations.

An authorized change to an objective requires a new revision with the reason, old and new statement digests, affected IDs and impact on dependent claims. Preserve superseded records. Correct only affected assurance files and retain unaffected evidence. New goals, production corrections or revisions to an original paper require a separate decision.

## 6. Frozen proof register

The following register is the readable rendering of objectives.json. Its SHA-256 is

**3edbfd4ace076dfbf402995621bdaaec4452b2bf6cb6d34dfc2e6bc0ac8b28d2**

Classical, single master key or seed, one profile at a time. Quantify over finite admissible query and byte budgets, with explicit probabilities and resource overhead. Adaptive oracle calls are classical. All operational preconditions are part of each theorem type.

### QMAC · QSA-LEAN-01

**Profiles.** 256-bit key, 32-byte nonce, 256-bit full tag.

Little-endian field blocks of 32 bytes. Model every message of byte length below 2^64 using representable chunks. One-shot comparison requires nonempty input. The streaming interface includes the empty message. cSHAKE256 uses the nonce as name and the information string as customization. The first 32 bytes give H and the next 32 give F.

For security require one secret uniform master key, a distinct nonce for each new tag under that key, full-tag checks and a PRF bound on the joint (H,F) output indexed by nonce and information. Nonce allocation is external.

**Evidence.** Specification 1a describes possible nonce increment. Use caller-controlled nonce uniqueness in the current header and the formal paper. Sections 2.3, 6 and 7 supply the framing and conditional MAC arguments. Track the empty-message API distinction.

**QMAC-01 · exact**

Prove irreducibility of X^256 + X^10 + X^5 + X^2 + 1 over GF(2). Prove the little-endian 32-byte conversion is a bijection and the modeled carryless multiplication and reduction agree with quotient-field multiplication.

**QMAC-02 · exact**

Prove injectivity of the framed sequence and its formal coefficient polynomial. Append 0x80 and zero fill even at a block boundary, then LE64(byte length), 23 zero bytes and 0x01. Include leading zero blocks and unequal lengths.

**QMAC-03 · exact**

For every admitted partition, prove the buffered fold yields the polynomial recurrence from zero with update (Y XOR B) times H, followed by the stated framing and XOR F. Show one-shot equivalence on its domain and give the empty streaming result.

**QMAC-04 · exact**

For distinct messages with at most d framed blocks and any fixed field offset, bound the probability of that hash difference under uniform H by min(1, d / 2^256). Count padding and length in d.

**QMAC-05 · conditional**

Bound first fresh full-tag acceptance with q tagging and v adaptive verification queries. Separate fresh derivation inputs from previously tagged inputs, exclude exact replays and account for the joint derivation advantage and d-dependent ideal loss. Give the single-attempt corollary.

### SCB · QSA-LEAN-02

**Profiles.** SCB-256, 32-byte seed, rate 136 / SCB-512, 64-byte seed, rate 72.

Use the SCB v1.d name, public personalization, CPU iterations c in 1..1000 and memory m in 1..128 MiB. Let B = m × 2^20 bytes and L = B / 64 lines. Generation and update take positive lengths. The 512 profile uses QSC's extended XOF parameters.

For the output game use a uniform secret seed, public fixed parameters, a successful fresh generation and a finite classical oracle-query budget. Bind the cSHAKE, SHA3 and SHAKE idealizations by their actual encodings. Repeated inputs to SHAKE share a consistent output stream.

**Evidence.** Specification 1.1a and formal sections 2–5 inform the schedule and seeded-output model. Bind the actual workspace lifetime, update and failure semantics to source. Separate deterministic cost accounting from claims about memory hardness.

**SCB-01 · exact**

Prove rate and key length selection for both seed widths, the exact named cSHAKE initialization and the SHA3 update of old key concatenated with seed. Show the defined encodings and domain choices in the model.

**SCB-02 · exact**

Show i ↦ (i div (4m)) + 4096 × (i mod (4m)) is a bijection on [0,L). Prove every 64-byte write is inside B and the schedule depends only on public costs.

**SCB-03 · exact**

For successful generation prove peak explicit workspace plus live index bytes B + L × sizeof(size_t) for 32- and 64-bit size_t. Prove 16L index-encoding bytes per iteration and c × 4m × B full-workspace hash-input bytes in total.

**SCB-04 · exact**

Prove deterministic state and requested output length for the specified fill and hash loop. Start the workspace at zero once per generation and preserve it between iterations. Account for each 4096-line absorption. On allocation failure prove output preservation and exactly the prior completed key updates.

**SCB-05 · conditional**

Bound the distinguishing advantage for one requested output versus uniform bytes of the same length in the declared ideal model. Account explicitly for oracle queries, key coincidences and shared SHAKE inputs. Exclude state exposure, arbitrary updates, low-entropy seeds and memory-hardness conclusions.

### Shared RCS and CSX record contract

**Encoding.** Fix or independently authenticate the ordered call schedule, including AAD and chunk lengths, order and checkpoint flags, in each key domain. A nonempty AAD call absorbs data then LE32 of its byte length, at most 2^32−1. Omit empty AAD. Each chunk authenticates the pre-transform counter bytes then ciphertext. A checkpoint absorbs the profile's LE64 suffix before full-round KMAC finalization.

**Counters and ownership.** Use admitted lengths with representable buffers including tags. Count blocks by summing per-chunk ceilings. Within a key domain require disjoint consumed counter intervals for encryption and distinct record identities, even for empty intervals. No wrap is allowed. One context has a single owner.

**Plaintext release.** Withhold the current final plaintext until the tag matches. Treat nonfinal output as caller-quarantined until a successful checkpoint. Dispose on tag mismatch and discard pending output. Retain the actual KMAC state after success. Reject replays outside the cipher via the stated record policy.

**Fresh contexts.** One finalized call per fresh context, fixed public shape for equal-length challenge alternatives, disjoint encryption ranges. Bound encryption privacy and the probability of accepting a fresh authenticated ciphertext, then compose under the stated reject rule. Exclude exact replay and challenge decryption.

**Retained state.** For a finite matching schedule of multiple chunks and checkpoints, compare equal-shape histories and bound first fresh acceptance. Bind freshness to the entire previously authenticated prefix and the external record policy. Require a distinct online tag-function premise for retained histories with consistent replies, independent of encryption under the ideal key split. State the verification-query guessing term and all loss terms. A one-shot KMAC premise is insufficient.

**Primitive assumptions.** Model a jointly pseudorandom derivation for the exact slices used. Quantify profile-specific cipher and tag-function advantages separately. Include the dependence of derivation and authentication on the same underlying Keccak family in the assumptions. Do not infer pseudorandomness from disjoint extraction intervals.

### RCS · QSA-LEAN-03

**Profiles.** RCS-256/14 / RCS-256/22 / RCS-512/21 / RCS-512/30.

32-byte blocks and 256-bit little-endian counter. Keys and full tags are 32 or 64 bytes. Total payload T ≤ 2^64−42, including zero. The byte counter starts at one. The checkpoint suffix is LE64(T + 41).

Assume the specific keyed 256-bit block permutation is pseudorandom at each selected round count. Track the switching loss for distinct counter blocks.

**Evidence.** Specification 1.0g and formal sections 2 and 6 use historical profile conventions. Apply the current 14/21 and 22/30 round assignments with full KMAC. The original fresh-context argument does not cover a retained state.

**RCS-01 · exact**

Prove byte/state conversion and a two-sided inverse for the keyed 256-bit block transform under each fixed round-key schedule, including the actual final round.

**RCS-02 · exact**

Prove round-key extraction from byte zero for 480, 736, 704 and 992 bytes respectively in listed profile order and separate MAC-key slices starting at 544, 816, 720 and 1008. Verify key and tag lengths.

**RCS-03 · exact**

Prove exact counter consumption, rejection of exhaustion, byte-count and tag-space checks and XOR round trip, including tails and carries on all admitted matching chunk schedules. Use the profile-specific zero-length contract.

**RCS-04 · exact**

Prove unambiguous decoding under the fixed schedule and matching encryption and decryption transcripts. Prove successful finalized recovery, current-chunk withholding and disposal on a mismatched tag, and continuation with the correct retained state. Model caller quarantine explicitly.

**RCS-05 · conditional**

Derive explicit fresh-context privacy and ciphertext-integrity bounds and their authenticated-encryption composition under the fresh game, profile-specific premises and one-shot full-tag KMAC assumption.

**RCS-06 · conditional**

Derive explicit privacy and first-fresh-acceptance bounds for the retained-state game under the distinct online authentication premise. Account for all accepted checkpoints and the number of verification attempts. Do not reset KMAC at checkpoints.

### CSX · QSA-LEAN-04

**Profiles.** CSX-512/20 / CSX-512/40.

128-byte blocks, 128-bit little-endian counter and 64-byte key and tag. Each chunk is nonempty. Total payload T < 2^64−1. The checkpoint suffix is LE64(T). The effective name is the default or a 14-byte truncated or zero-padded information string.

Assume a PRF bound for the selected keyed counter-to-keystream function after feed-forward. Require one effective name and profile per key domain.

**Evidence.** Specification 1.0f and formal sections 2.5 and 5 address historical 40-round and single-call behavior. Freeze both current round counts and model the post-feed-forward keyed output. State the schedule and continuation assumptions separately.

**CSX-01 · exact**

Prove two-sided inversion for the 64-bit modular-add, XOR and rotate mixing rounds and their composition before feed-forward. Specify the post-feed-forward output separately.

**CSX-02 · exact**

Prove effective name normalization and separate 64-byte cipher and KMAC slices at offsets 0 and 72 of the derived stream. No injectivity requirement on raw information strings.

**CSX-03 · exact**

Prove exact counter consumption, rejection of exhaustion, byte-count and tag-space checks and XOR round trip, including tails and carries on all admitted matching chunk schedules. Use the profile-specific zero-length contract.

**CSX-04 · exact**

Prove unambiguous decoding under the fixed schedule and matching encryption and decryption transcripts. Prove successful finalized recovery, current-chunk withholding and disposal on a mismatched tag, and continuation with the correct retained state. Model caller quarantine explicitly.

**CSX-05 · conditional**

Derive explicit fresh-context privacy and ciphertext-integrity bounds and their authenticated-encryption composition under the fresh game, profile-specific premises and one-shot full-tag KMAC assumption.

**CSX-06 · conditional**

Derive explicit privacy and first-fresh-acceptance bounds for the retained-state game under the distinct online authentication premise. Account for all accepted checkpoints and the number of verification attempts. Do not reset KMAC at checkpoints.

## 7. Reproducibility references

The controlled package includes inventory.json, objectives.json and qualification.json. The inventory identifies the 11 source publications, 34 selected assurance files and 15 source and header identities. The dependency lock and action commits are in the qualification manifest.

- [QSC assurance catalogue at the frozen revision](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/README.md)
- [Lean proof validation and axiom checks](https://lean-lang.org/doc/reference/latest/ValidatingProofs/)
- [Lean release used for qualification](https://github.com/leanprover/lean4/releases/tag/v4.37.0)
- [Mathlib source revision](https://github.com/leanprover-community/mathlib4/tree/b19a33db3379b26e9dd8e640ee93c4f0548fca0a)
- [VCVio source and dependency manifest](https://github.com/Verified-zkEVM/VCVio/blob/7afd4eb5305c91131136797f3b7b477c651b85cd/lake-manifest.json)
