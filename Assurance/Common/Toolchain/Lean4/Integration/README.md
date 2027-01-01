# QSA-LEAN-12 · Shared primitive integration

2027-01-01 · QRCS internal design assurance

**Accepted for the 17 registered model statements.** All four component verifiers passed on the public QSC Ubuntu runner. The calculations use the byte definitions from QSA-LEAN-10 and QSA-LEAN-11.

[Measured commit](https://github.com/QRCS-CORP/QSC/commit/e7107254d29dc8145452fc100936d1eac51e96f2) · [Frozen plan](plan.json) · [Statement and dependency records](Results/evidence-review.json) · [Archive hashes](Results/SHA256SUMS)

## Hosted execution

| Public run | Job | Result | Statement checks | Archived evidence |
|---|---|---|---:|---|
| [53201378241](https://github.com/QRCS-CORP/QSC/actions/runs/53201378241) | [164749076330](https://github.com/QRCS-CORP/QSC/actions/runs/53201378241/job/164749076330) | failure | 0 | [18425956967](Results/QSA-LEAN-12_18425956967.zip) |
| [53201622840](https://github.com/QRCS-CORP/QSC/actions/runs/53201622840) | [164749841631](https://github.com/QRCS-CORP/QSC/actions/runs/53201622840/job/164749841631) | failure | 0 | [18426291460](Results/QSA-LEAN-12_18426291460.zip) |
| [53202077306](https://github.com/QRCS-CORP/QSC/actions/runs/53202077306) | [164751303673](https://github.com/QRCS-CORP/QSC/actions/runs/53202077306/job/164751303673) | success | 17 | [18426138992](Results/QSA-LEAN-12_18426138992.zip) |

Two preliminary builds stopped before any registered verifier ran. Run 53201378241 required an explicit map argument in the byte-list length lemma. Run 53201622840 exposed a reserved Lean identifier in the RCS and CSX proofs, excessive unfolding in CSX setup and a redundant CSX tactic. The corrected proof uses the escaped identifier and an explicit state conversion. The registered declarations and all 17 proposition types stayed identical. Both diagnostic archives are retained.

Each verifier checked the complete registered Lean type and reported its transitive logical dependencies. All dependencies were within the qualified allowlist. The measurement used Lean 4.37.0 with 12 locked dependency revisions. The runner compiled 160 imported sources, six integration modules and four new verifiers in a clean workspace. Only these new verifiers were scheduled. No earlier test vector, verifier or qualification control was run.

The review matched the public run, commit, job, artifact, compressed bytes, member hashes, command order per construction, full type hashes and logical dependencies. The original archives are retained here independently of the Actions expiry policy. The commit for this record has no workflow changes.

## Construction coverage

| Model | Statements | What the equations connect |
|---|---|---|
| QMAC | L12-01 to L12-03 | The 32-byte nonce is the function name. The 32-byte master and customization select one cSHAKE256 response. Bytes 0–31 supply H and 32–63 supply F to the keyed table, streaming tag and polynomial evaluator. |
| SCB-256 and SCB-512 | L12-04 to L12-07 | The named v1.d initialization uses cSHAKE. Empty customization and name in the fill path select SHAKE. The model reads the framed sponge input once, carries the workspace through the SHA3 passes and expands the result with SHAKE. |
| All four authenticated RCS profiles | L12-08 to L12-12 | One finite response supplies the round material and the MAC key at the next whole block. The fresh tag and retained checkpoint equations use the same fixed permutation. |
| CSX20 and CSX40 | L12-13 to L12-17 | Both profiles use the normalized 14-byte name with empty customization. One response supplies the two 64-byte keys at offsets 0 and 72. Fresh tags and retained checkpoints use the common byte sponge. |

## Key extraction and record semantics

| Profile | Rate in bytes | Schedule or cipher key byte range | MAC key byte range | Tag bytes |
|---|---:|---|---|---:|
| RCS-256 | 136 | 0–479 | 544–575 | 32 |
| RCS-256 extended | 136 | 0–735 | 816–847 | 32 |
| RCS-512 | 72 | 0–703 | 720–783 | 64 |
| RCS-512 extended | 72 | 0–991 | 1008–1071 | 64 |
| CSX20 and CSX40 | 72 | 0–63 | 72–135 | 64 |

All ranges are inclusive and zero-based. The cSHAKE requests use the profile fields from the existing construction models. The shared byte view preserves XOR, zero extension and byte order across the record and sponge representations. For each valid buffer position, the equations cover absorption of the encoded tag length, final padding, the requested prefix and the complete post-permutation state.

The fresh KMAC equality applies to every finite tag-table entry and to records whose authenticated frame fits the table bound. The history theorem follows the model's sequence of framed calls. Each checkpoint retains the lanes for the next update. A node observes the specified lane prefix. Interpreting it as an emitted tag requires the corresponding final call.

## Scope of acceptance

These are functional equalities for Lean byte models. They use the qualified toolchain and the common 24-round Keccak permutation. The 72-byte-rate cSHAKE and KMAC modes are QSC extensions. Interpretation of encoded lengths follows the QSA-LEAN-11 representability conditions. The SCB equations identify the primitive outputs at internally framed addresses. Other address families remain external to each adapter.

All ten C source and header blob identities matched the original QSC source revision in the plan. They identify the intended call sites. The checks do not establish C or machine-code equivalence, timing properties, memory safety or cryptographic strength. Earlier probability bounds retain their hypotheses. No security-bit rating or external certification is issued.

## Registered statements

| ID | Construction | Export | Meaning |
|---|---|---|---|
| L12-01 | QMAC | [jointRow](QmacIntegration.lean) | Map the nonce, customization and key to each byte of the named cSHAKE256 row. |
| L12-02 | QMAC | [extraction](QmacIntegration.lean) | Recover H and F from successive 32-byte halves of a single response. |
| L12-03 | QMAC | [keyedTags](QmacIntegration.lean) | Bind the keyed table, arbitrary message partitions and polynomial tag to the same two halves. |
| L12-04 | SCB | [encodedRows](ScbIntegration.lean) | Interpret complete encoded addresses directly through the shared Keccak sponge. |
| L12-05 | SCB | [operations](ScbIntegration.lean) | Identify seed derivation, workspace streams, SHA3 digests and final expansion. |
| L12-06 | SCB | [blockStream](ScbIntegration.lean) | Match the line, full-block and variable output reads to the shared stream. |
| L12-07 | SCB | [generation](ScbIntegration.lean) | Match the quantitative release to the recursive workspace and digest model and prove the length. |
| L12-08 | RCS | [keySlices](RcsIntegration.lean) | Bind the model and quantitative key projections to the corresponding finite cSHAKE response. |
| L12-09 | RCS | [progressBytes](RcsIntegration.lean) | Match byte updates to the shared sponge for every starting state and input. |
| L12-10 | RCS | [seal](RcsIntegration.lean) | Prove trailer, delimiter, final state and output equivalence for every valid buffer position. |
| L12-11 | RCS | [freshTags](RcsIntegration.lean) | Identify the entire fresh tag oracle and all in-range framed records with fixed-output KMAC. |
| L12-12 | RCS | [history](RcsIntegration.lean) | Prove cursor, buffer invariant, sponge state and tag agreement throughout retained histories. |
| L12-13 | CSX | [keySlices](CsxIntegration.lean) | Bind the model and quantitative key projections to the corresponding finite cSHAKE response. |
| L12-14 | CSX | [progressBytes](CsxIntegration.lean) | Match byte updates to the shared sponge for every starting state and input. |
| L12-15 | CSX | [seal](CsxIntegration.lean) | Prove trailer, delimiter, final state and output equivalence for every valid buffer position. |
| L12-16 | CSX | [freshTags](CsxIntegration.lean) | Identify the entire fresh tag oracle and all in-range framed records with fixed-output KMAC. |
| L12-17 | CSX | [history](CsxIntegration.lean) | Prove cursor, buffer invariant, sponge state and tag agreement throughout retained histories. |

## Reused evidence

The earlier evidence reviews, manifests and primary result archives are pinned in the plan. The four constructions are checked in isolated Lean module paths. Shared inputs are compiled once per clean workspace.

- [QSA-LEAN-06](https://github.com/QRCS-CORP/QSC/actions/runs/53073813003)
- [QSA-LEAN-07](https://github.com/QRCS-CORP/QSC/actions/runs/53083676353)
- [QSA-LEAN-08](https://github.com/QRCS-CORP/QSC/actions/runs/53187818511)
- [QSA-LEAN-09](https://github.com/QRCS-CORP/QSC/actions/runs/53189242328)
- [QSA-LEAN-10](https://github.com/QRCS-CORP/QSC/actions/runs/53194990505)
- [QSA-LEAN-11](https://github.com/QRCS-CORP/QSC/actions/runs/53199627693)
