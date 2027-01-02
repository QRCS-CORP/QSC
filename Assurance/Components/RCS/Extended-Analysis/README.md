# RCS extended analytical review | QSA-04

Use the measured profile and record schedule. The separate model results retain their assumptions and establish no general correspondence to compiled code. The [implementation results](../../../../Assurance-Reports/Components/RCS.md#3-recorded-results) identify the tested builds. The analysis below retains its original assumptions and limits.

[Read the RCS assessment](../../../../Assurance-Reports/Components/RCS.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L290)

[Component assurance report](../README.md) · [QSC Assurance catalogue](../../../README.md) · [Author-review status](../AUTHOR-REVIEW-STATUS.json) · [Supplement integrity manifest](../REVIEW-SHA256SUMS)

**December 12, 2026.** Original RCS design and research: John G. Underhill. This supplement extends the mathematical, construction-security and compiled-implementation assessment of the qualified RCS profiles at [source baseline 6b9f223](https://github.com/QRCS-CORP/QSC/commit/6b9f223b84b0614557d4051892786a0fcdbaa914). It retains the original author-review disposition and is integrated as research-review evidence, not a declaration of final formal-design acceptance.

## Executive assessment

The extended review strengthens the positive technical assessment of RCS. Conservative nonlinear diffusion bounds cover all four round/key profiles. The source-aligned construction analysis supplies conditional privacy and integrity arguments for an agreed framing model and a separate ideal-permutation state-chain submodel. Expanded machine-code reconciliation covers every original release profile, including the original optimized MSVC executables, with positive findings for the compiled comparison and secure-erasure leaves.

This review establishes exact round and arithmetic properties, conservative individual-trail bounds for the four round profiles, and inspected release-binary properties. It also specifies the conditional construction-security argument; the remaining aggregate cryptanalytic, chained-state and interprocedural questions are identified in the analytical disposition table.

## 1. Quantitative mathematical analysis

| Exact check | Outcome |
|---|---:|
| Nonzero-input differential distribution entries | 65,280 |
| Maximum nontrivial S-box differential probability | 2^-6 |
| Nonzero-mask Walsh coefficients | 65,025 |
| Maximum absolute S-box correlation | 2^-3 |
| MixColumns nonzero square minors | 69/69 |
| Transposed MixColumns nonzero square minors | 69/69 |
| Conservative four-round active-S-box lower bound | 25 |

The four-round wide-trail argument uses the distinct Rijndael-256 ShiftRows offsets and the MDS branch number of five. The resulting lower bounds and individual-trail limits are:

| Profile | Rounds | Minimum active S-boxes | Differential characteristic upper bound | Absolute linear trail contribution upper bound |
|---|---:|---:|---:|---:|
| RCS-256 default | 14 | 80 | 2^-480 | 2^-240 |
| RCS-512 default | 21 | 126 | 2^-756 | 2^-378 |
| RCS-256 extended | 22 | 130 | 2^-780 | 2^-390 |
| RCS-512 extended | 30 | 180 | 2^-1080 | 2^-540 |

The differential characteristic bounds apply in the independent-uniform-round-key/Markov model. The linear bounds apply to individual trail contributions. These are favourable quantitative design results, not aggregate differential or linear-hull bounds, full-cipher PRP advantage estimates or effective security-bit figures.

[Detailed mathematical argument](../Design/TRAIL-BOUNDS.md) · [Computed results](../Design/trail-bounds.json) · [Exact arithmetic script](../Design/Proofs/trail_bounds.py).

## 2. Chained-state construction analysis

The source-aligned conditional analysis models an agreed public framing schedule, disjoint counter allocation, independent derived key material in the security hybrid, and authenticated plaintext release. Under the specified primitive assumptions and admitted grammar, the review establishes the following conditional bounds:

```text
Adv_priv <= epsilon_KDF + epsilon_PRP + sigma(sigma-1)/2^257
Adv_int  <= epsilon_KDF + epsilon_online + min(1, q_v/2^t)
```

Here sigma counts distinct consumed 256-bit counter blocks, q_v counts verification attempts, and t is 256 or 512 according to the tag profile. The epsilon terms represent the respective assumed primitive advantages; epsilon_online is specific to the chained authentication interface and is not the ordinary one-shot KMAC security advantage.

The review also develops a separate secret-uniform-root ideal-permutation model for chained authentication. Its bound does not transfer directly to real keyed initialization or the shared cSHAKE/Keccak derivation and authentication construction. The remaining work is the justification of that real online primitive advantage, the admitted transcript grammar and the profile-specific primitive assumptions.

[Stateful construction-security review](../Design/CHAINED-STATE-REVIEW.md) · [Original design reconciliation](../Design/RECONCILIATION.md).

## 3. Retained-release machine-code assessment

| Measurement | Recorded result |
|---|---:|
| Original release binary identities reconciled | 26/26 |
| Linux ELF profiles reconciled | 24 |
| ELF instruction-byte rows matched | 116,321 |
| ELF instruction bytes matched | 486,840 |
| Named reachable function instances indexed across profiles | 912 |
| Original MSVC PE release profiles reconciled | 2 |
| Byte-identical mapped RCS/dependency intervals | 46/46 per MSVC profile |
| Differences across each 133,600-byte MSVC text-section comparison | 17 bytes |
| Normalized comparison variants semantically reviewed | 8 |
| Normalized secure-erasure variants semantically reviewed | 5 |

The examined comparison bodies accumulate the full comparison without a content-dependent early exit. The examined erasure bodies retain zero stores. The reviewed leaf variants cover all 26 original release profiles. The mapped MSVC intervals are byte-identical to their corresponding original release intervals; this is scoped code correspondence rather than whole-binary identity. The direct-transfer inventory improves traceability and identifies runtime boundaries; it is not a complete interprocedural secret-data-flow proof.

[Detailed semantic review](../Analysis/TRANSITIVE-MACHINE-CODE-REVIEW.md) · [Per-profile binary inventory](../Analysis/transitive-inventory.json) · [Reviewed leaf variants](../Analysis/leaf-variants.json) · [Inventory script](../Analysis/transitive_inventory.py).

## 4. Acceptance disposition

| Analytical obligation | Recorded disposition |
|---|---|
| Profile-specific quantitative cryptanalytic bounds | Conservative active-S-box and individual differential/linear trail bounds established; aggregate and wider attack-class/PRP bounds open. |
| Chained-state security reduction | Fixed-framing conditional argument and ideal-permutation submodel established for review; real online authentication reduction and general framing remain open. |
| Transitive machine-code assessment | Original release provenance, direct-call inventory and comparison/erasure leaf review completed; complete interprocedural semantic assessment and runtime contracts remain open. |
| Overall QSA-04 acceptance | Scoped implementation evidence remains integrated; full formal-design and transitive acceptance held. |

See the [original author-review handoff](../AUTHOR-REVIEW.md) and [machine-readable review status](../AUTHOR-REVIEW-STATUS.json) for the exact recorded dispositions.

## 5. Evidence provenance and integrity

The 11 original supplement files, including the manifest of the ten substantive files, have been preserved byte-for-byte. Their original Git blob identities and SHA-256 manifest were verified during integration. Two large derived records were restored from the existing retained archives and accepted only after their exact original SHA-256 digests matched; see the [record-transfer verification run](https://github.com/QRCS-CORP/QSC/actions/runs/49047436100). No production executable or prior qualification workload was run for this transfer.

From the component directory, `sha256sum -c REVIEW-SHA256SUMS` verifies the original supplement. The [component manifest](../SHA256SUMS) and [central manifest](../../../SHA256SUMS) cover the integrated publication. The reproduction commands and tool requirements remain in the [original handoff](../AUTHOR-REVIEW.md#files-and-reproduction). The existing [qualification archives](../Results/README.md), source revisions, claim statuses and formal papers remain unchanged.
