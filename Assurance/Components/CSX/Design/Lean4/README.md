# CSX-512 · Lean 4 design analysis

**QSA-LEAN-04 · QRCS-LEAN-1.0 · Frozen revision 1 · 30 December 2026**

The two authenticated profiles share a 16-word state, a 128-bit little-endian counter and 64-byte tags. Analyze each round count under a separate key domain. The 20-round default and the 40-round extended profile both use 24-round Keccak for authentication. The central distinction is between the invertible mixing core and the keyed output after feed-forward. Only the latter supplies the stream.

[CSX.lean](CSX.lean) contains structural lemmas in `QRCS.CSX.Model`. This document gives the reasoning and open work for the six reserved exports under `QRCS.CSX`. It makes no claim of hosted execution or acceptance. A control pass in QSA-LEAN-00 cannot close a CSX objective.

## Evidence and profile boundary

- [QSC at 58fcb80](https://github.com/QRCS-CORP/QSC/tree/58fcb80c538a777565c114372eb74ced3dc500fe) supplies [csx.c](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c) and [csx.h](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.h). The inventory matches these files to qualification revision `023889ab3573c1be6fb4bb340aa5bbe59f4fa407`.
- [QSA-05A](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/CSX/README.md) records [42 successful jobs](https://github.com/QRCS-CORP/QSC/actions/runs/49054036048) over 22 implementation profiles, 88 known-answer records and 1,232 reference records. The 512 inverse trials and three integer-model checks support correspondence. The design claim remains held and the binary claim remains partial.
- [Specification 1.0f](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/csx_specification.pdf) and [formal paper §§2.5 and 5](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/docs/pdf/csx_formal.pdf) supply the historical scope. The [source reconciliation](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/CSX/Design/RECONCILIATION.md) distinguishes the 40-round single-call argument from current configurations. John G. Underhill authored the designs and papers.

## Exact obligations

### CSX-01 · coreInverse

In `csx_permute_p1024c` (lines 67–187), one elementary write changes lane d using a distinct lane a. Addition modulo 2^64 is undone by subtraction. The other write rotates the XOR of the destination and source to the left. To undo it, rotate right and XOR the unchanged source. The bit-position proof splits where the rotation wraps.

The model packages both inverse identities in `Mix`. It composes eight writes per quarter round and uses the eight ordered lane and rotation tuples from the scalar double round. `reversiblePairs` quantifies over every state and every number of double rounds. Instantiate it with 10 and 20. `feedForward` adds back each original word modulo 2^64. The output encoding concatenates 16 little-endian words. No inverse property transfers through that addition.

**Remaining.** Check the registered profile instantiations against the expected type, review the lane schedule and link the output encoding to the source. SIMD and compiled-code equivalence are outside this model.

### CSX-02 · keyLayout

In `qsc_csx_initialize` (lines 944–1027), empty information selects the 14 ASCII bytes of `CSX512-KMAC512`. Otherwise copy the first 14 bytes, padding a short input on the right with zeros. `nameWidth` captures the fixed width. No injectivity is required of raw inputs. In one cSHAKE stream, the cipher uses offsets [0,64) and KMAC uses [72,136). `sliceSeparation` checks all pairs of byte positions. Distinct positions alone provide no key-independence premise.

**Remaining.** Relate the normalization and slicing definitions byte for byte to the two squeeze calls and to `csx_load_key` (lines 889–916). Words 0–7 contain the derived key, 8–11 and 14–15 contain fixed constants, and 12–13 contain the counter.

### CSX-03 · counterStream

Requires CSX-01 and CSX-02. For a chunk of n bytes, `blockCeiling` equates the source quotient-plus-tail formula to ⌊(n + 127)/128⌋. Sum that charge separately for each call. For example, two one-byte calls consume two blocks and a single two-byte call consumes one. Under matching schedules the same byte positions receive the same pad, so `xorRecovery` is the elementary round-trip identity.

For a valid two-word counter and a charge below 2^64, `counterCheck` relates the high-word test in `csx_transform_valid` (lines 1068–1085) to a strict bound on the next counter. Starting at 2^64−1, one block carries to the high word. Starting at 2^128−1, one block is inadmissible.

**Remaining.** Prove the complete schedule induction and match the C admission and state transitions. Require n > 0, updated total T < 2^64−1, KMAC position below 72 and representable output space including a 64-byte tag at a checkpoint. Account for discarded tail bytes, carries and rejection before transformation.

### CSX-04 · recordSemantics

Requires CSX-03. Fix or independently authenticate the ordered AAD lengths, chunk lengths and checkpoint flags. Each nonempty AAD call contributes data followed by LE32(length). Omit empty AAD. Each chunk contributes its 16 pre-transform counter bytes followed by ciphertext. At each checkpoint absorb LE64(T) before tag finalization. These fixed lengths determine successive field boundaries. A decoder uses that external schedule and checks each suffix.

For matching peers, equal starting states and equal absorbed prefixes imply matching checkpoint inputs. A valid full tag enables the current final transform. A mismatch disposes the state and withholds the current final plaintext. The caller must quarantine any earlier nonfinal output and discard pending bytes on failure. Success preserves the actual ongoing authentication state. See `qsc_csx_extended_transform` and [qsc_kmac_finalize](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/sha3.c).

**Remaining.** Mechanize decoder correctness and the paired state-machine invariant, including a nonfinal call, a failed checkpoint and two successful checkpoints with continuation. Keep the caller release and replay policy explicit.

## Conditional security arguments

Both objectives require CSX-02 through CSX-04. Use a classical experiment with a single uniform key, one effective name and one round profile. Fix finite budgets for time, encrypted blocks σ, authenticated bytes B, genuine checkpoints h and fresh verification attempts v. Require disjoint encryption intervals, unique record identities, matched public shapes and exclusive context ownership. Exclude exact replay and challenge decryption. Measure privacy by the absolute difference between correct hidden-bit guessing probability and one half.

Let D bound replacement of the actual derived key pair by jointly uniform independent keys in the shared Keccak environment. Let Sᵣ bound replacing the keyed **post-feed-forward** stream for profile r by a consistent random function on the 128-bit counters. Let F bound the one-shot tag-function replacement and O bound the distinct online tag-function replacement. Each replacement term is a distinguishing probability gap at the corresponding simulator budget. The tag premise must remain valid in the presence of the other modeled interfaces.

### CSX-05 · freshSecurity

Allow one finalized call per fresh context. After key and stream replacement, distinct encrypted block positions receive independent pads. Equal public shapes give identically distributed ciphertexts in the privacy game. In the separate integrity game replace the full tag function by a consistent random function. A new admissible transcript has an independent 512-bit answer. Before the first fresh acceptance the verification simulator can reject fresh guesses, charging at most v / 2^512 across attempts.

| Target | Conditional upper bound |
|---|---|
| Encryption privacy | D + Sᵣ |
| First fresh acceptance | D + F + v / 2^512 |
| Privacy with the rejecting decryption interface | (D + Sᵣ) + (D + F + v / 2^512) |

The composition expression conservatively charges the two separate reductions. Cap probabilities at one and the guessing advantage at one half. The simulator handles at most σ encryption-block calls and h + v tag decisions, plus derivation and the transcript processing over B bytes. The bound assumes F is a tag PRF gap. A direct MAC unforgeability premise would need its own convention for verification loss.

### CSX-06 · onlineSecurity

Use a fixed finite sequence of nonempty calls and checkpoints. The tag oracle indexes replies by the full authenticated history through each checkpoint, consistently reusing the answer on identical histories. A successful checkpoint advances the retained state. Require the online replacement hypothesis for this exact interface, including continuation. With caller quarantine, the same privacy reasoning yields D + Sᵣ. First fresh acceptance is bounded conditionally by D + O + v / 2^512. O is evaluated over all h genuine checkpoints, all v attempts and their prefixes. If the simulator reconstructs histories by replaying prefixes, charge their total length including repetitions.

For a nonempty example, use two checkpoints on successive one-byte calls, distinct consumed blocks and one fresh verification. In the ideal tag game the guessing term is 2^−512. This describes the ideal experiment only.

**Remaining for both games.** Encode the games, simulators, freshness predicates, budget transformations and probability inequalities in Lean. Check the joint derivation premise and the distinct full-tag premises for the actual shared Keccak interfaces. Review each profile's full statement independently. Neither primitive advantage estimates nor a security-bit rating follow from these formulas.

## Supporting proof record

Lean 4.37.0 accepted 9 supporting lemmas in local preflight with warnings treated as errors. The [axiom log](preflight.log) and [scope record](claims.json) identify every declaration and the module digest. The [QSA-LEAN-04 analysis source](CSX.lean) is self-contained with the Lean distribution.

The [shared hosted qualification](../../../../Common/Toolchain/Lean4/Results/README.md) checked seven toolchain controls. All 6 CSX construction objectives remain open under the [frozen register](../../../../Common/Toolchain/Lean4/objectives.json). No native implementation equivalence or independent certification is claimed.
