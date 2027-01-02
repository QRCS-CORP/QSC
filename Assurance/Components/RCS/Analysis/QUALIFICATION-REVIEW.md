# RCS qualification review

This earlier review preserves the questions raised before consolidation. The implementation report identifies which observations support the later decision.

[Implementation results](../../../../Assurance-Reports/Components/RCS.md) · [Model evidence](../../../../Assurance-Reports/Lean4/RCS.md) · [Original document](https://github.com/QRCS-CORP/QSC/blob/6d9730a3d47d14160602e0859dba90ae35f0c2db/Assurance/Components/RCS/Analysis/QUALIFICATION-REVIEW.md)

**Historical review, superseded by the consolidated QSA-04 publication.** The original review below is retained for provenance. The current [component assessment](../README.md#final-technical-security-assessment), [result index](../Results/results.json), [coverage records](../Results/coverage.json) and [primary evidence index](../Results/README.md) govern the current interpretation: maximum target absolute t-statistic 4.297904; 984/984 combined scalar lines per round profile; 60 original and supplemental archives; integrated on master in commit [`9ef2d5f`](https://github.com/QRCS-CORP/QSC/commit/9ef2d5f0029041df20efcc69761b214bd298a822). The remaining formal design and transitive machine-code obligations are recorded in the current component report.

Source baseline: [6b9f223b84b0614557d4051892786a0fcdbaa914](https://github.com/QRCS-CORP/QSC/commit/6b9f223b84b0614557d4051892786a0fcdbaa914).

## Executed qualification results

All 44 registered implementation, timing, formal and mathematical qualification jobs have successful executions, together with six performance profiles.

| Measurement | Recorded outcome |
|---|---:|
| Compiler/backend/round profiles | 26 |
| Release and instrumented builds | 52 |
| Frozen known-answer case executions | 1,040 |
| Independent reference-record executions | 2,912 |
| Named functional/state group executions | 260 |
| Fuzz executions | 200,000 |
| Independent-context concurrent transactions | 2,048 |
| Target timing observations | 7,998,240 |
| Maximum target absolute t-statistic | 2.871756 |
| CBMC targets | 6 |
| Successful target property-check outcomes | 38,838 |
| BINSEC targets | 4 |
| Round-algebra obligations | 4 |
| Arithmetic/key-slice model obligations | 9 |
| Performance profiles | 6 |

Both scalar GCC configurations recorded zero analyzer diagnostics. Coverage reports record 979/984 lines executed and 145/182 branches taken at least once.

## Primary execution provenance

- [Implementation campaign](https://github.com/QRCS-CORP/QSC/actions/runs/48723808971)
- [Selected platform and algebra targets](https://github.com/QRCS-CORP/QSC/actions/runs/48725461410)
- [Formal and dynamic qualification](https://github.com/QRCS-CORP/QSC/actions/runs/48726682448)
- [Performance and platform qualification](https://github.com/QRCS-CORP/QSC/actions/runs/48728017571)

The review package retains 50 original artifact archives. All 50 GitHub SHA-256 digests and 907 internal manifest entries were independently reconciled. The separate repository-relative delivery includes the browsable result catalogue, individual test and execution records, artifact member register, original archives, design supplement and root catalogue overlay.

## Acceptance scope

The execution matrix is complete. The remaining publication review concerns coverage-gap disposition, full semantic machine-code review across backends and profile-specific construction-security arguments. The published formal paper describes an older authentication-round configuration; the current source uses full-round KMAC in both round profiles. The source-aligned single-call security argument is conditional on the stated primitive, transcript and counter-allocation assumptions. The verified arithmetic and algebraic properties are distinct from a proof of full-cipher security.

The canonical root Assurance catalogue is not yet present on master. The complete evidence overlay has therefore not been promoted to master. Preserve the original test runner revisions and the original archived evidence. No production source files were changed.
