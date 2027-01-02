# CSX source and formal analysis reconciliation

The source comparison below is a dated review. The later model results and measured implementations are recorded separately.

[Implementation results](../../../../Assurance-Reports/Components/CSX.md) · [Model evidence](../../../../Assurance-Reports/Lean4/CSX.md) · [Original document](https://github.com/QRCS-CORP/QSC/blob/6d9730a3d47d14160602e0859dba90ae35f0c2db/Assurance/Components/CSX/Design/RECONCILIATION.md)

**Review disposition: scoped positive design assessment; new analytical conclusions for author review.** Original CSX design and research: John G. Underhill. Source baseline [023889ab3573c1be6fb4bb340aa5bbe59f4fa407](https://github.com/QRCS-CORP/QSC/commit/023889ab3573c1be6fb4bb340aa5bbe59f4fa407). The exact formal paper and specification are retained in design artifact [16650063565](https://github.com/QRCS-CORP/QSC/actions/runs/49054036048/artifacts/16650063565); its internal manifest was independently verified.

## Construction reconciliation

The current source uses 16 unsigned 64-bit state words, a 512-bit derived cipher subkey, six fixed constant words, two counter words, and 20 or 40 ARX rounds followed by modular-addition feed-forward. The original paper's Table 1 describes the eight mixing tuples and rotation constants used in the scalar reference. The historical specification revision 1.0f describes 40 rounds and optional reduced-round authentication. The current implementation uses 20 rounds by default, 40 optionally, and 24-round Keccak in both authenticated profiles. The historical documents remain unchanged.

The effective cSHAKE name is 14 bytes. The first and second 72-byte squeeze blocks supply the first 64 bytes of cipher and MAC key material respectively; the extraction intervals are disjoint. Joint pseudorandomness is a distinct cryptographic assumption. Profile selection is fixed within the admitted derived-key domain; do not infer independently derived profile keys from the round-count macro.

The current transform rejects zero-length payloads, reserves UINT64_MAX for invalidated state, checks 128-bit counter exhaustion, and consumes whole 128-byte keystream blocks per nonempty chunk. Finalized decryption verifies before releasing the current plaintext; non-final output must remain quarantined. The authentication state is retained after a successful checkpoint, so repeated finalized calls are not independent one-shot KMAC calls.

## Recorded mathematical evidence

[Design execution](https://github.com/QRCS-CORP/QSC/actions/runs/49054036048/job/150889607022) passed. The reversible modular additions, XORs and rotations establish invertibility of the pre-feed-forward mixing core. The executed inverse checks comprise 256 public deterministic states per profile. The feed-forward output was measured over 16 states and all 1024 individual bit flips per state, separately at 20 and 40 rounds.

| Rounds | Observations | Minimum changed bits | Maximum changed bits | Mean changed bits |
|---:|---:|---:|---:|---:|
| 20 | 16,384 | 442 | 579 | 512.108765 |
| 40 | 16,384 | 450 | 575 | 511.809448 |

Three integer-model checks returned UNSAT for the negated obligations: counter nonwrap, byte-count bound and disjoint extraction intervals. See [model](Proofs/model.py) and the original design archive. These results support structural coherence and empirical diffusion; they are not bounds on differential or linear characteristic probability, algebraic degree, or adversarial distinguishing advantage.

## Review of the existing security argument

The paper's Sections 2.5 and 5 specify a fresh-context single-call Encrypt-then-MAC argument and explicitly exclude the extended interface. Section 2.5 correctly specifies omission of the AAD length field when AAD is empty; the abbreviated Section 3.2 transcript should be reconciled to that definition. The 40-round scope and Q1 generic key-search interpretation must not be silently extended into an unconditional theorem for both profiles.

The paper's Theorem 1 uses a permutation switching term on a 1024-bit domain. The pre-feed-forward ARX map is publicly specified and reversible, whereas the security-critical object is the **secret-keyed counter-to-keystream function after modular-addition feed-forward**. Invertibility of the mixing core does not imply that feed-forward is a permutation, nor does an ideal-permutation switching argument alone establish the required PRF assumption. A source-aligned proof should instead assume or establish the advantage for that actual keyed function for each profile. Preserve the original Encrypt-then-MAC contribution and revise the modeling step under the author's approval.

A conditional fixed-framing hybrid uses joint subkey pseudorandomness, profile-specific keystream PRF security, disjoint consumed counter intervals, and a correctly modeled online chained authentication advantage. Under the admitted public framing and finalized-release discipline, privacy is conditional on the KDF and keystream PRF advantages; integrity is conditional on the KDF and online-authentication advantages plus the generic 512-bit fresh-tag guessing term. The one-shot KMAC assumption alone does not establish the real online keyed-state property. General framing, replay policy, continuation and key-domain allocation require a source-specific proof. This review does not declare a new accepted theorem.

## Cryptanalytic disposition

The paper itself describes its differential and linear estimates as heuristic (Section 6.1), and its reduced-round observations as empirical (Section 6.3). They are preserved as historical research, not substituted for exact characteristic/hull bounds. The present experiments support rapid diffusion at both current round profiles; they do not validate the historical algebraic-degree recurrence, reduced-round advantage figures or an effective 512/256-bit security theorem. A generic 512-bit master-key search target and its Q1 Grover interpretation remain distinct from an established construction-specific security level.

**Open:** profile-specific quantitative ARX cryptanalytic margins, proof for the actual keyed feed-forward function and chained authentication, and author approval of substantive new conclusions. No confirmed vulnerability is asserted by these observations. No production source or original paper was modified.

## Conditional construction-security statement

For each fixed round profile, effective customization domain and valid public framing schedule, model the actual keyed feed-forward counter-to-keystream function as a PRF from the 128-bit counter domain to 1024-bit outputs. The admitted experiment requires disjoint consumed counter ranges, unique session/record allocation, replay policy and quarantine until successful final authentication. The schedule is fixed or independently authenticated; this statement does not establish injectivity for every permitted API call sequence.

Under joint pseudorandomness of the derived cipher and authentication material, replacing the actual keyed feed-forward function with a random function gives independently sampled pads at distinct consumed counter positions. The classical privacy advantage is bounded by epsilon_KDF + epsilon_PRF under these allocation requirements. If allocation can fail, its failure probability must be added. No 1024-bit permutation switching term is justified solely by invertibility of the ARX core.

For integrity, assume the real keyed online authentication interface is indistinguishable from a consistent random tag for each distinct admitted checkpoint history, with advantage epsilon_online. Provided freshness is defined relative to the agreed history and replay policy, the first-fresh-acceptance advantage is at most epsilon_KDF + epsilon_online + min(1, q_v/2^512), where q_v counts fresh verification attempts. This is a conditional hybrid argument; the real online primitive advantage must still be established for the retained-state construction. Neither the primitive advantages nor a full-construction security-bit estimate follows from the recorded diffusion measurements. This new analytical statement is retained for author review and does not revise the original formal paper.
