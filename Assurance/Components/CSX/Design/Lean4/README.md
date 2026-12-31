# CSX-512 · Lean 4 design analysis

**QSA-LEAN-04 · QRCS-LEAN-1.0 · Frozen revision 1 · 30 December 2026**

The two authenticated profiles share a 16-word state, a 128-bit little-endian counter and 64-byte tags. Analyze each round count under a separate key domain. The 20-round default and the 40-round extended profile both use 24-round Keccak for authentication. The central distinction is between the invertible mixing core and the keyed output after feed-forward. Only the latter supplies the stream.

**CSX-01 through CSX-04 checked exact and CSX-05 checked conditional for CSX-512/20 and CSX-512/40.** See [scalar core and feed-forward](Core/README.md), [effective names and key layout](Keys/README.md), [counter consumption and matching XOR](Counter/README.md), [authenticated records](Record/README.md) and [fresh-context bounds](Fresh/README.md). CSX-06 remains open. The [original supporting lemmas](CSX.lean) are retained separately.

## Evidence and profile boundary

- [QSC at 58fcb80](https://github.com/QRCS-CORP/QSC/tree/58fcb80c538a777565c114372eb74ced3dc500fe) supplies [csx.c](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c) and [csx.h](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.h). The inventory matches these files to qualification revision `023889ab3573c1be6fb4bb340aa5bbe59f4fa407`.
- [QSA-05A](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/CSX/README.md) records [42 successful jobs](https://github.com/QRCS-CORP/QSC/actions/runs/49054036048) over 22 implementation profiles, 88 known-answer records and 1,232 reference records. The 512 inverse trials and three integer-model checks support correspondence. The design claim remains held and the binary claim remains partial.
- [Specification 1.0f](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/csx_specification.pdf) and [formal paper §§2.5 and 5](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/csx_formal.pdf) supply the historical scope. The [source reconciliation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/CSX/Design/RECONCILIATION.md) distinguishes the 40-round single-call argument from current configurations. John G. Underhill authored the designs and papers.

## Exact obligations

### CSX-01 · coreInverse

[QRCS.CSX.coreInverse](Core/CoreInverse.lean) proves both inverse compositions for every 16-word input in the two current scalar profiles. Each double round performs 32 modular additions and 32 rotated XOR writes. The source loop executes 10 pairs for CSX-512/20 and 20 pairs for CSX-512/40.

The output step adds each original word back modulo 2^64. Lean specifies the resulting 128 bytes as sixteen little-endian stores and proves the value at each byte offset. The inverse theorem ends before feed-forward. Security of the keyed stream requires a separate premise.

[The model review](Core/README.md) links the registered statement, source checks, profile instantiations, boundary witnesses and public evidence.

### CSX-02 · keyLayout

[QRCS.CSX.keyLayout](Keys/KeyLayout.lean) proves that an empty information string selects `CSX512-KMAC512`. A nonempty string supplies up to 14 bytes, with zeros filling any shortfall. The two authenticated profiles use the same normalization rule.

Two consecutive 72-byte cSHAKE blocks supply cipher bytes 0–63 and KMAC bytes 72–135. The theorem proves that both state-loading paths place the cipher key in words 0–7, the fixed constants in 8–11 and 14–15, and the nonce in 12–13, all little-endian. Distinct byte ranges alone give no key-independence guarantee.

[The model review and hosted evidence](Keys/README.md) record both instantiations, the source and reference mapping, and the exact scope of the claim.

### CSX-03 · counterStream

[QRCS.CSX.counterStream](Counter/CounterStream.lean) proves the exact arithmetic admission conditions, consecutive 128-bit counter use and XOR recovery for admitted matching chunk schedules. Each nonempty call consumes the ceiling of its own length divided by 128. A tail discards its unused pad bytes. The successor must fit in 128 bits.

Both public transforms reject zero bytes. The updated byte total must stay below 2^64−1 and the KMAC entry position below 72. A checkpoint requires room in the host size type for 64 additional bytes. The [proof review and evidence](Counter/README.md) cover both host widths, the low-word carry, vector batch arithmetic, partial calls and both round profiles. Authentication decisions and plaintext release belong to CSX-04.

### CSX-04 · recordSemantics

[QRCS.CSX.recordSemantics](Record/RecordSemantics.lean) proves unique transcript decoding under a fixed or independently authenticated schedule. Matching peers agree on the framed bytes and the state after every admitted prefix. Checkpoints authenticate the cumulative byte count and retain the post-squeeze state for continuation.

**Caller contract.** Quarantine nonfinal plaintext until a full tag verifies. A mismatch leaves the current output unchanged and disposes of the context. The modeled caller discards pending bytes and stops. Previously verified releases stand. The [proof review and evidence](Record/README.md) separate these caller duties from the public transforms.

## Conditional security arguments

Both objectives require CSX-02 through CSX-04. Use a classical experiment with a single uniform key, one effective name and one round profile. Fix finite budgets for time, encrypted blocks σ, authenticated bytes B, genuine checkpoints h and verification attempts v. Charge repeated checks to v. Require disjoint encryption intervals, unique record identities, matched public shapes and exclusive context ownership. Exclude exact replay and challenge decryption. Measure privacy by the absolute difference between correct hidden-bit guessing probability and one half.

Let D bound replacement of the actual derived key pair by jointly uniform independent keys in the shared Keccak environment. Let Sᵣ bound replacing the keyed **post-feed-forward** stream for profile r by a consistent random function on the 128-bit counters. Let F bound the one-shot tag-function replacement and O bound the distinct online tag-function replacement. Each replacement term is a distinguishing probability gap at the corresponding simulator budget. The tag premise must remain valid in the presence of the other modeled interfaces.

### CSX-05 · freshSecurity

[QRCS.CSX.freshSecurity](Fresh/FreshSecurity.lean) is **checked conditional** for both profiles. Each fresh context has a fixed associated-data shape and a single nonempty finalized call. The public schedule assigns a payload length to each starting nonce. Encryption uses distinct nonces and disjoint counter intervals. Challenges use equal lengths. Checks against issued transcripts are rejected. An unissued transcript may be checked repeatedly.

Write U = D + Sᵣ and J = D + F + v / 2⁵¹². The privacy and integrity reductions each charge the joint key replacement once.

| Experiment | Conditional upper bound |
| --- | --- |
| Encryption privacy with all checks rejected | min(½, U) |
| Probability of a first fresh acceptance | min(1, J) |
| Authenticated-encryption privacy with live, replay-filtered decryption | min(½, U + J) |

The [review and retained evidence](Fresh/README.md) identify the three assumptions, required simulator coverage, exact uniform-function calculation and costs. The proof gives no numerical security estimate for the primitives.

### CSX-06 · onlineSecurity

Use a fixed finite sequence of nonempty calls and checkpoints. The tag oracle indexes replies by the full authenticated history through each checkpoint, consistently reusing the answer on identical histories. A successful checkpoint advances the retained state. Require the online replacement hypothesis for this exact interface, including continuation. With caller quarantine, the same privacy reasoning yields D + Sᵣ. First fresh acceptance is bounded conditionally by D + O + v / 2^512. O is evaluated over all h genuine checkpoints, all v attempts and their prefixes. If the simulator reconstructs histories by replaying prefixes, charge their total length including repetitions.

For a nonempty example, use two checkpoints on successive one-byte calls, distinct consumed blocks and one fresh verification. In the ideal tag game the guessing term is 2^−512. This describes the ideal experiment only.

**Remaining for CSX-06.** Formalize the retained-state game, online tag premise, simulators, history costs and bounds. The one-shot tag premise in CSX-05 covers fresh contexts only.

## Supporting proof record

Lean 4.37.0 accepted 9 supporting lemmas in local preflight with warnings treated as errors. The [axiom log](preflight.log) and [scope record](claims.json) identify every declaration and the module digest. The [QSA-LEAN-04 analysis source](CSX.lean) is self-contained with the Lean distribution.

The [shared hosted qualification](../../../../Common/Toolchain/Lean4/Results/README.md) checked seven toolchain controls. The [claim record](claims.json) credits CSX-01 through CSX-04 as checked exact and CSX-05 as checked conditional. CSX-06 remains open under the [frozen register](../../../../Common/Toolchain/Lean4/objectives.json). No native implementation equivalence or independent certification is claimed.
