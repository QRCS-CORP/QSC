# QSA-04 extended analytical author-review handoff

This handoff recorded the limits of the December author review. The implementation report distinguishes the observed behaviour from the separate design questions.

[Implementation results](../../../Assurance-Reports/Components/RCS.md) · [Model evidence](../../../Assurance-Reports/Lean4/RCS.md) · [Original document](https://github.com/QRCS-CORP/QSC/blob/6d9730a3d47d14160602e0859dba90ae35f0c2db/Assurance/Components/RCS/AUTHOR-REVIEW.md)

**December 12, 2026 | HOLD for full acceptance.** This supplement concerns the existing, source-pinned RCS evidence package. Original RCS design and research: John G. Underhill. The source baseline is `6b9f223b84b0614557d4051892786a0fcdbaa914`; the last known published assessment is `609e15346adce7196fea8ef444982ffd3636612b`. No changes to the production source, original evidence, original formal papers or public repository have been made. No prior qualification workload was repeated.

| Obligation | New result | Disposition |
|---|---|---|
| Profile-specific cryptanalytic bounds | Exact S-box DDT and Walsh checks; four-round wide-trail argument; minimum active-S-box bounds of 80, 126, 130 and 180 in the four profiles | Positive individual-trail results; broader cryptanalysis and aggregate bounds open |
| Chained-state security | Source-aligned fixed-grammar confidentiality and first-fresh-forgery reduction; separate secret-uniform-root ideal-permutation bound | Conditional; real online primitive reduction and unrestricted framing not established |
| Transitive machine code | 26 original release identities, ELF instruction-byte checks, original MSVC text reconciliation, direct-transfer inventory, eight compare and five erase leaf variants reviewed | Positive scoped findings; full interprocedural semantic and runtime assessment open |

## Files and reproduction

- [Mathematical supplement](Design/TRAIL-BOUNDS.md), [computed records](Design/trail-bounds.json), [exact arithmetic script](Design/Proofs/trail_bounds.py).
- [Stateful construction review](Design/CHAINED-STATE-REVIEW.md).
- [Machine-code review](Analysis/TRANSITIVE-MACHINE-CODE-REVIEW.md), [binary inventory](Analysis/transitive-inventory.json), [leaf review records](Analysis/leaf-variants.json), [inventory script](Analysis/transitive_inventory.py).
- [Machine-readable disposition](AUTHOR-REVIEW-STATUS.json).

The retained QSA-04 component directory, containing its original `References/reference.py` and `Results` registers, is the input to the scripts. Extract the original and supplemental `github-actions-artifact-ID.zip` files into a single input directory. Python 3.11+ and LLVM objdump 17.0 (for the PE disassembly) were used. The scripts do not invoke production executables or qualification harnesses.

```sh
python3 Assurance/Components/RCS/Design/Proofs/trail_bounds.py Assurance/Components/RCS > trail-bounds.json
python3 Assurance/Components/RCS/Analysis/transitive_inventory.py Assurance/Components/RCS /path/to/original/archives /path/to/review-output
```

The inventory runner produces the raw normalized leaf listing; the manual leaf dispositions in the delivered `leaf-variants.json` are a review layer added after execution. `REVIEW-SHA256SUMS` covers the files in this supplemental delivery only. The existing published component and central manifests are not overwritten by this author-review supplement. After author approval and resolution of relevant open obligations, the accepted subset must be added to the canonical publication and both integrity manifests regenerated.

The original paper's single-call contributions remain intact. The new mathematical and conditional security arguments are material research-review additions under QRCS-FAPS-1.0. Do not treat them as author-approved or publicly accepted. The report records a fixed-framing security-model restriction; it does not report a confirmed exploit or perform a production repair.
