# CSX authenticated encryption

**Lean verified the 20-round and 40-round CSX models, from loading the key and nonce to checking the tag and continuing a record stream.** The two profiles use the same key derivation inputs. Applications that use both profiles must separate their key domains. Each security bound applies to one selected round count.

[Lean 4 assurance](README.md) · [QSC assurance](../README.md) · [Shared functions](Primitives.md) · [Security assumptions](Quantitative.md) · [Integration](Integration.md)

**17 statements through QSA-LEAN-12** · 12 exact and 5 conditional · Lean 4.37.0

The [CSX security report](CsxSecurity.md) covers 18 further statements in QSA-LEAN-16. The proof directory counts them separately.

## What changes with the profile

CSX works on sixteen 64-bit words. A pair of rounds applies column and diagonal operations. Lean proves that reversing the operations restores the original state and that applying them after the inverse also restores the input.

| Profile | Pairs of rounds | Counter | Keystream block | Master key and full tag, each |
|---|---|---|---|---|
| CSX-512/20 | 10 | 16 bytes | 128 bytes | 64 bytes |
| CSX-512/40 | 20 | 16 bytes | 128 bytes | 64 bytes |

After the mixing rounds, CSX adds each original word back to its corresponding result modulo 2⁶⁴. This step is called **feed-forward**. The inverse proof applies to the mixing rounds. A separate result specifies every byte of the 128-byte output after feed-forward. The security analysis uses that output as the keystream and requires a separate estimate for each round count.

## From master key to working keys

An empty information string selects the 14-byte name `CSX512-KMAC512`. Otherwise the first 14 supplied bytes form the name, with zero bytes filling any unused positions. The name and master key enter QSC’s extended cSHAKE512 function with an empty customization string. Changing bytes after the fourteenth position leaves the name unchanged.

| Zero-based output positions | Use |
|---|---|
| 0–63 | 64-byte cipher key loaded into state words 0–7 |
| 64–71 | Unused tail of the first 72-byte block |
| 72–135 | 64-byte KMAC key from the next block |

Both state-loading paths place the constants in words 8–11 and 14–15 and the nonce in words 12–13. Words use little-endian order. The round selector enters neither the name nor the derivation request. With the same master key and effective name, both profiles receive the same two keys. Choosing a different round count alone cannot separate the key domains.

## Record processing and plaintext release

Each positive-length payload call consumes one counter per complete 128-byte block plus one for a partial block. Unused bytes in a partial block do not carry into the next call. Match the chunk sizes at both peers. A call must leave room for a successor in the 128-bit counter and keep the cumulative payload count strictly below 2⁶⁴ − 1. The KMAC entry position must be below 72. At a checkpoint the host size type and the caller’s buffers must accommodate the payload and 64-byte tag.

**Example.** Starting at counter 2¹²⁸ − 2, an otherwise valid 128-byte request advances to 2¹²⁸ − 1. A 129-byte request needs two blocks and fails before output because the successor would exceed the counter range. Both profiles also reject zero-length payload calls.

### Which bytes the tag covers

Fix or independently authenticate the order, field lengths and checkpoint flags. For that schedule, Lean proves that each authenticated byte sequence identifies the original events and that matching peers reach the same state at every step.

| Event | Input to KMAC |
|---|---|
| Nonempty associated data, up to 2³² − 1 bytes per call | The data and its 4-byte little-endian length. Empty associated data contributes no bytes. |
| Payload | The 16-byte little-endian counter at entry and the ciphertext |
| Checkpoint | The same payload fields and the updated cumulative payload count in eight little-endian bytes |

At a checkpoint KMAC absorbs the encoded 512-bit output length, applies the final padding and releases the first 64 bytes of the resulting state. The next record starts with those retained lanes, an empty pending KMAC buffer, the advanced counter and the cumulative byte count. The transmitted tag follows the ciphertext and is excluded from the next record’s input.

**Caller responsibility.** Hold plaintext from nonfinal calls privately. Release it in order with the current plaintext only when the full tag verifies. A mismatch leaves the current output unchanged and disposes of the context. A payload preflight rejection leaves the context and output unchanged. The modeled caller discards pending plaintext and stops on failure. Earlier verified releases stand.

The model disposes of the context if an associated-data call exceeds the four-byte length limit. A C build with assertions enabled can stop earlier on this invalid input.

## Security bounds for one profile

The experiment uses one uniformly random 64-byte master key, one effective name, a finite classical observer and equal public lengths for the two message alternatives. The caller owns the context exclusively, assigns unique starting nonces, reserves disjoint encryption counter ranges and filters replays. Permitted checks exclude issued transcripts and challenge decryption.

A **fresh context** handles one nonempty finalized payload. A **retained context** continues across authenticated checkpoints. Verification in the retained model must extend an authorized history through an unissued terminal checkpoint. The forgery event is the first acceptance of a new eligible record or history. Privacy measures how far the probability of correctly identifying the encrypted alternative differs from one half.

| Experiment | Conditional upper bound |
|---|---|
| Privacy when every verification request is rejected, either context policy | min(½, D + Sᵣ) |
| Forgery in fresh contexts | min(1, D + F + G) |
| Fresh-context privacy when permitted decryptions can succeed | min(½, 2D + Sᵣ + F + G) |
| Forgery across retained checkpoints | min(1, D + O + G) |

Each primitive term bounds a change in the observer’s acceptance probability at the declared workload. D covers replacing the jointly derived cipher and KMAC keys with independent uniform keys. Sᵣ covers replacing the selected 20-round or 40-round keystream with a consistent random function of the counter. The joint derivation appears once in the fresh privacy proof and once in the integrity proof, so the combined result includes 2D.

F covers full tags for individual fresh records. O covers the stateful tag function on complete histories, including repeated prefixes and previous finalizations. O requires its own estimate. For retained state, the proof treats privacy with all checks rejected and the chance of a forgery separately. It leaves continuation after a successful forgery outside the claim.

The [shared-function proof](CsxSecurity.md) gives sufficient allowances **D = ηD + δD**, **F = ηF + δF** and **O = ηO + δO**. Each η bounds the change from fixed Keccak to a single sampled permutation in the corresponding experiment. For derivation, δD compares the resulting output with one uniform string before key extraction. For authentication, δF and δO bound the probability of a disagreement along the adaptive path under a pairing that preserves both distributions. The comparison uses the full tag for a disclosure and only the match decision for a submitted candidate. Sᵣ remains specific to the selected keystream, S₂₀ or S₄₀. All seven numerical estimates for each profile remain open.

**Numerical example.** With v verification attempts, the full-tag guessing term is G = v / 2⁵¹². At 2³² attempts it equals 2⁻⁴⁸⁰. If each applicable primitive term is at most 2⁻¹³¹ for the selected workload, the bounds in the table are at most 2⁻¹²⁸. The numerical estimates for D, Sᵣ, F and O remain assumptions. The small guessing term alone cannot determine the security of the complete construction.

The estimates must cover the same public Keccak functions and all permitted simulations. Count every encrypted block, including discarded tails, each genuine record or checkpoint and every attempted verification. Repeated visits to a retained history count the full prefix and each event again. The model assumes full tags and excludes state rollback, combined use of profiles under one key, multiple users and quantum queries.

## Proof and evidence index

The CSX model follows [QSC source](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.c) and its [public interface](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Source/QSC/csx.h) at revision `58fcb80`. The source mapping is a manual review. Lean checks the mathematical model. The linked records identify the statement, assumptions, source hashes and verification job.

Each ID opens the Lean declaration file. **Exact** results cover every case in the stated domain. **Conditional** results require the named assumptions.

### Construction

[Design report](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/README.md) · [Claim register](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/claims.json)

| Proof | Class | What the proof establishes | Evidence |
|---|---|---|---|
| [CSX-01](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Core/CoreInverse.lean) | Exact | The mixing rounds have a two-sided inverse. The separate feed-forward equation determines every output byte. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Core/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Core/Results/evidence-review.json) |
| [CSX-02](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Keys/KeyLayout.lean) | Exact | The name, key positions, constants and nonce words agree across the supported state-loading paths. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Keys/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Keys/Results/evidence-review.json) |
| [CSX-03](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Counter/CounterStream.lean) | Exact | Matching calls recover the plaintext by XOR and use consecutive counters. Invalid lengths, tag space and counter exhaustion trigger rejection. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Counter/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Counter/Results/evidence-review.json) |
| [CSX-04](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Record/RecordSemantics.lean) | Exact | Matching peers agree on framed bytes and retained state. The caller’s release policy prevents a failed checkpoint from releasing pending plaintext. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Record/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Record/Results/evidence-review.json) |
| [CSX-05](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Fresh/FreshSecurity.lean) | Conditional | The round-specific keystream and other primitive estimates yield privacy and forgery bounds for one finalized payload per new context. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Fresh/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Fresh/Results/evidence-review.json) |
| [CSX-06](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Online/OnlineSecurity.lean) | Conditional | The retained model bounds privacy with all checks rejected and first forgery across checkpoints under the stateful tag assumption. | [Review](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Online/README.md) · [Record](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Online/Results/evidence-review.json) |

### Quantitative results

[Derivations and examples](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Quantitative/README.md) · [Checked statements](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Quantitative/Results/evidence-review.json)

| Proof | Class | What the proof establishes |
|---|---|---|
| [L09-01](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Quantitative/CsxProjection.lean) | Exact | The quantitative model selects the same keys and uses the complete post-feed-forward block for each profile. |
| [L09-02](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Quantitative/CsxThresholds.lean) | Exact | The arithmetic criterion finds the largest verification count certified by the specified probability budget when the primitive terms fit. |
| [L09-03](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Quantitative/CsxAccounting.lean) | Exact | Resource accounting separates the two round profiles, the two tag interfaces and the cost of repeated histories. |
| [L09-04](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Quantitative/CsxFreshQuant.lean) | Conditional | The covered estimates imply the fresh-context bounds, including privacy with eligible decryption. |
| [L09-05](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Quantitative/CsxHistoryQuant.lean) | Conditional | The covered estimates imply the two retained-state bounds with the actual checkpoint and prefix counts. |
| [L09-06](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Components/CSX/Design/Lean4/Quantitative/CsxApplications.lean) | Conditional | The hypothetical estimates imply the stated numerical targets for both profiles at the registered verification limit. |

### Integration with the shared primitives

[Integration report](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/README.md) · [Checked statements](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/Results/evidence-review.json)

| Proof | Class | What the proof establishes |
|---|---|---|
| [L12-13](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/CsxIntegration.lean) | Exact | Both keys come from the specified positions of one cSHAKE response under the normalized 14-byte name. |
| [L12-14](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/CsxIntegration.lean) | Exact | Every update agrees with the shared sponge for arbitrary bytes and starting state. |
| [L12-15](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/CsxIntegration.lean) | Exact | The length trailer, delimiter, padding and finalization yield the same 64-byte tag and retained state as the shared sponge. |
| [L12-16](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/CsxIntegration.lean) | Exact | Every admitted fresh record uses KMAC on the model’s authenticated bytes. |
| [L12-17](https://github.com/QRCS-CORP/QSC/blob/2e12c17993746015c3a81b3f456b794a92a05c7d/Assurance/Common/Toolchain/Lean4/Integration/CsxIntegration.lean) | Exact | Replaying the authenticated history reproduces the cursor, valid buffer position, entire retained state and checkpoint tag. |

## Corresponding implementation record

All 42 jobs passed. The comparison covered 220 named group executions across 22 implementation profiles using the two evaluated round counts. The [CSX implementation report](../Components/CSX.md) identifies the tested builds and procedures. The [proof directory](Evidence.md) lists the checked statements separately. A match on a recorded input cannot by itself establish correspondence between the whole implementation and the mathematical model.
