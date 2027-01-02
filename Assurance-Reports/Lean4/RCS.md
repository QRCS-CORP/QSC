# RCS authenticated encryption

**Lean verified that RCS peers using the same key material and call schedule recover the original bytes and agree on the authentication state after each accepted step.** All four authenticated profiles satisfy the model’s counter and length checks. The security proofs distinguish a new context for one record from a context that continues across several authenticated records.

[Lean 4 assurance](README.md) · [QSC assurance](../README.md) · [Shared functions](Primitives.md) · [Security assumptions](Quantitative.md) · [Integration](Integration.md)

**17 statements through QSA-LEAN-12** · 12 exact and 5 conditional · Lean 4.37.0

The [RCS security report](RcsSecurity.md) covers 18 further statements in QSA-LEAN-15. The proof directory counts them separately.

## How RCS selects its keys

RCS transforms 32-byte blocks. Lean verified both directions of the inverse for every block and every fixed schedule of round keys. The first key combines with the input before the rounds. The last round omits the column mixing operation. This result establishes invertibility for each schedule. The security argument separately specifies how the keyed transformation must behave when an observer can request outputs.

For R rounds the schedule uses 32 × (R + 1) bytes. The expansion reads complete cSHAKE blocks, so the KMAC key starts at the next full block boundary. Byte positions below start at zero and include both endpoints.

| Profile | Rounds | Master key and full tag, each | cSHAKE block | Round key bytes | KMAC key bytes |
|---|---|---|---|---|---|
| RCS-256 default | 14 | 32 bytes | 136 bytes | 0–479 | 544–575 |
| RCS-256 extended | 22 | 32 bytes | 136 bytes | 0–735 | 816–847 |
| RCS-512 default | 21 | 64 bytes | 72 bytes | 0–703 | 720–783 |
| RCS-512 extended | 30 | 64 bytes | 72 bytes | 0–991 | 1,008–1,071 |

These are the authenticated profiles in the cited source. The 72-byte rate uses QSC’s extended cSHAKE and KMAC parameters. All profiles use 24-round Keccak for authentication. The disjoint byte ranges establish which bytes each operation receives. The separate joint derivation assumption covers their statistical behavior in the security experiment.

## How to keep both peers synchronized

Each payload call uses one counter for each complete 32-byte block and one more for a nonempty tail. Any unused part of the last block is discarded before the next call. The 256-bit little-endian counter must have room for the successor after every call. The cumulative payload limit is 2⁶⁴ − 42 bytes. The entry position in the KMAC buffer must be below the profile rate. At a checkpoint, the payload length plus the full tag must fit the host size type and the caller must provide that storage.

**Example.** A single 32-byte call consumes one counter. Two calls of 1 and 31 bytes consume two. Matching payload totals alone cannot synchronize the peers. Agree on the call boundaries and the checkpoint flags before processing.

### What a checkpoint authenticates

Fix or independently authenticate the order and lengths of the associated data and payload calls, including which calls end in a tag. Under that schedule, Lean proves that the starting state and the authenticated bytes uniquely determine the events.

| Event | Bytes entered into KMAC |
|---|---|
| Nonempty associated data, up to 2³² − 1 bytes per call | Data followed by its 4-byte little-endian length. Empty associated data contributes no bytes. |
| Payload | The 32-byte counter at entry followed by the ciphertext |
| Checkpoint | The same payload fields, then the updated cumulative payload length plus 41 in eight little-endian bytes |

The extra 41 accounts for the initial count of one, 32 nonce bytes and eight length bytes. An empty checkpoint still authenticates the counter and length and can release previously held plaintext. It consumes no new counter block.

### What the caller must release or discard

Nonfinal calls may return plaintext before authentication. Keep those bytes private until a complete tag verifies. At a successful checkpoint, release the pending and current bytes in order. The context retains the advanced counter, cumulative count and post-finalization KMAC state. A later record continues from that state.

A payload preflight rejection leaves the context and current output unchanged. A tag mismatch leaves the current output untouched and disposes of the context. The modeled caller stops and discards pending plaintext on failure. Earlier verified releases remain valid.

The model disposes of the context if an associated-data call exceeds the four-byte length limit. A C build with assertions enabled can stop earlier on this invalid input.

## Security bounds for the two context policies

A **fresh context** handles one finalized payload. A **retained context** continues after a successful checkpoint. A successful forgery means the first acceptance of a valid tag for a new eligible record or checkpoint history. The caller filters replays and excludes decryption of issued challenges. Retained checks must extend authorized prefixes.

The experiments use one uniformly random master key, a fixed profile and customization, a classical observer and finite resource limits. Both message alternatives have matching public lengths and boundaries. Each session has one owner and a unique starting nonce, including for empty records. Encryption must reserve disjoint counter ranges across sessions.

Privacy measures how much the probability of identifying the encrypted alternative differs from one half. Integrity measures the probability of at least one successful forgery.

| Experiment | Conditional upper bound |
|---|---|
| Privacy when the receiver rejects every check, either context policy | min(½, D + P + S) |
| Forgery in fresh contexts | min(1, D + F + G) |
| Fresh-context privacy when permitted decryptions can succeed | min(½, 2D + P + F + S + G) |
| Forgery across retained checkpoints | min(1, D + O + G) |

**Reading the terms.** D bounds the effect of replacing the jointly derived round and authentication keys with independent uniform values. P covers replacement of the keyed block transform by a random permutation. F covers tags on complete fresh records. O covers the continuing tag operation on full histories, including shared prefixes and earlier checkpoints. Each term bounds the change in an observer’s acceptance probability under the corresponding replacement. The fresh privacy and integrity arguments each require the joint key comparison, giving 2D in their combined bound.

With σ consumed blocks, v verification attempts and t full tag bits, the exact contributions are **S = σ(σ − 1) / 2²⁵⁷** for changing sampling without replacement to independent sampling and **G = v / 2ᵗ** for guessing tags. Repeated attempts count toward v. For retained state, the privacy experiment rejects every check. Its separate forgery bound uses O. The one-record estimate F cannot supply O or establish privacy after a successful forgery.

The [shared-function proof](RcsSecurity.md) gives sufficient allowances **D = ηD + δD**, **F = ηF + δF** and **O = ηO + δO**. Each η bounds the change from fixed Keccak to a single sampled permutation in the corresponding experiment. For derivation, δD compares the resulting output with one uniform string before key extraction. For authentication, δF and δO bound the probability that a reply disagrees with the corresponding ideal table along the observed path under a valid pairing. P remains a separate requirement for the keyed RCS block permutation. All seven numerical estimates remain open.

**Numerical example.** At most 2³² encryption blocks and 2³² attempts give S below 2⁻¹⁹³ and G at most 2⁻²²⁴ for a 256-bit tag or 2⁻⁴⁸⁰ for a 512-bit tag. If each applicable primitive term is at most 2⁻¹³² for this workload, each displayed bound is at most 2⁻¹²⁸. These assumed primitive estimates remain open.

The estimates must cover all simulations with the same public Keccak functions. The workload includes setup, local operations, consumed blocks, issued records or checkpoint tags, verification attempts and authenticated bytes. Each revisit to a retained prefix counts its bytes and events again. The result concerns the stated single-key classical model with full tags, exclusive state ownership and no rollback.

## Proof and evidence index

The RCS model follows [QSC source](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.c) and its [public interface](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/rcs.h) at revision `58fcb80`. The source mapping is a manual review. Lean checks the mathematical model. The linked records identify the statement, assumptions, source hashes and verification job.

Each ID opens the Lean declaration file. **Exact** results cover every case in the stated domain. **Conditional** results require the named assumptions.

### Construction

[Design report](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/README.md) · [Claim register](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/claims.json)

| Proof | Class | What the proof establishes | Evidence |
|---|---|---|---|
| [RCS-01](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Core/CoreInverse.lean) | Exact | The 32-byte block transform and explicit inverse cancel in either order, including the actual final round. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Core/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Core/Results/evidence-review.json) |
| [RCS-02](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Layout/KeyLayout.lean) | Exact | Both key storage layouts select the specified schedule and KMAC key intervals, with the correct profile and tag lengths. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Layout/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Layout/Results/evidence-review.json) |
| [RCS-03](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Counter/CounterStream.lean) | Exact | Valid calls consume consecutive counters. Rejected calls stop before output. Matching schedules recover every payload by XOR. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Counter/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Counter/Results/evidence-review.json) |
| [RCS-04](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Record/RecordSemantics.lean) | Exact | Peers agree on authenticated frames and checkpoint state. The modeled caller releases verified bytes and discards pending data on failure. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Record/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Record/Results/evidence-review.json) |
| [RCS-05](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Fresh/FreshSecurity.lean) | Conditional | Fresh records admit separate privacy and integrity bounds and a combined bound with eligible decryption. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Fresh/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Fresh/Results/evidence-review.json) |
| [RCS-06](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Online/OnlineSecurity.lean) | Conditional | Continuing histories admit a privacy bound with all checks rejected and a forgery bound under the stateful tag assumption. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Online/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Online/Results/evidence-review.json) |

### Quantitative results

[Derivations and examples](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Quantitative/README.md) · [Checked statements](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Quantitative/Results/evidence-review.json)

| Proof | Class | What the proof establishes |
|---|---|---|
| [L08-01](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Quantitative/RcsProjection.lean) | Exact | Each quantitative profile selects exactly the schedule and KMAC bytes used by the record model. |
| [L08-02](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Quantitative/RcsThresholds.lean) | Exact | An integer inequality checks whether the available verification budget meets a probability target, including the zero-attempt case. |
| [L08-03](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Quantitative/RcsAccounting.lean) | Exact | The simulation budgets cover block, record, checkpoint, verification and byte counts for each comparison. |
| [L08-04](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Quantitative/RcsFreshQuant.lean) | Conditional | The profile-specific estimates imply the fresh-context bounds. |
| [L08-05](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Quantitative/RcsHistoryQuant.lean) | Conditional | The retained-context bounds account for the full cost of revisiting authenticated prefixes. |
| [L08-06](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/RCS/Design/Lean4/Quantitative/RcsApplications.lean) | Conditional | The stated hypothetical estimates imply the registered numerical targets across all four profiles. |

### Integration with the shared primitives

[Integration report](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/README.md) · [Checked statements](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/Results/evidence-review.json)

| Proof | Class | What the proof establishes |
|---|---|---|
| [L12-08](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/RcsIntegration.lean) | Exact | One finite cSHAKE response supplies both key regions in the construction and the quantitative model. |
| [L12-09](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/RcsIntegration.lean) | Exact | Every record update agrees with the shared sponge at the same starting state and buffer position. |
| [L12-10](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/RcsIntegration.lean) | Exact | The encoded output length, delimiter and padding yield the same tag and complete retained state as the shared sponge. |
| [L12-11](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/RcsIntegration.lean) | Exact | The fresh tag function agrees with KMAC on the model’s authenticated bytes for every admitted frame. |
| [L12-12](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/RcsIntegration.lean) | Exact | Replaying the full event history reproduces the cursor, buffer bound, retained sponge and tag at each checkpoint. |

## Corresponding implementation record

The tested implementations agreed with the reference across 26 profiles. The native record covers 260 named group executions. The [RCS implementation report](../Components/RCS.md) identifies the tested builds and procedures. The [proof directory](Evidence.md) lists the checked statements separately. A match on a recorded input cannot by itself establish correspondence between the whole implementation and the mathematical model.
