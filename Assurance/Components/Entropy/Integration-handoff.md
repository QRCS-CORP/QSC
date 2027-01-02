# QSA-06A / QSA-06B integration handoff

The handoff describes how QRCS integrated the original acquisition and generator evidence. The current decision separately identifies unavailable and inapplicable observations.

[Implementation results](../../../Assurance-Reports/Components/Entropy.md) · [Original document](https://github.com/QRCS-CORP/QSC/blob/6d9730a3d47d14160602e0859dba90ae35f0c2db/Assurance/Components/Entropy/Integration-handoff.md)

Source baseline: [4889ff080750cbbe490b18253040201a38863736](https://github.com/QRCS-CORP/QSC/commit/4889ff080750cbbe490b18253040201a38863736). Core execution: [run 49419778805](https://github.com/QRCS-CORP/QSC/actions/runs/49419778805), [tested workflow revision](https://github.com/QRCS-CORP/QSC/commit/d923cd0b3b4d5afebcb88b12ff06184f298f2c94). Timing and formal execution: [run 49420158696](https://github.com/QRCS-CORP/QSC/actions/runs/49420158696), [revision](https://github.com/QRCS-CORP/QSC/commit/64b01c72f11f9d311754eed93f84a853b6fcf51b). Selected formal retry: [run 49420478014](https://github.com/QRCS-CORP/QSC/actions/runs/49420478014).

The scoped implementation executions are complete. Full assurance acceptance remains held pending the residual verification and dependency reconciliation recorded in the shared registers.

Owned paths: Assurance/Components/Entropy, CSG, HCG and SecureRandom, plus the ten uniquely named randomness workflow files. No changes to production source, original tests, licenses, root assurance catalogue or shared Common infrastructure were made.

The scoped execution record and original artifact register are in [Results](Results/README.md). Retain the complementary original archives separately from the component overlay. Integrate only the owned files after review; the central owner regenerates the root catalogue, claims, applicability, dependencies and integrity manifest. The AVX-512 initial unsupported runner and CSG initial unwind-bound record remain retained. Full acceptance is held as stated in the applicability and claim records; no physical ETR qualification or numerical min-entropy claim is made.

The supplemental handoff adds 48 passing contract-group executions, five passing performance jobs, nine original supplemental archives and the extended analytical review. See [supplemental results](Results/supplemental-results.json) and [extended analysis](Extended-Analysis/README.md). The supplemental archive is separate from the original 17-archive handoff. No production files or root registers are changed.

## Final-gate handoff

The additional four workflows completed all ten intended jobs, including native CSP contracts, extended lifecycle/API and bounded public-fixture fuzzing, and four scalar relational targets. The ten original final-gate primary archives are registered in [final-gate-progress.json](Results/final-gate-progress.json); 326 internal manifest entries were verified. The owned workflow count is now ten. QSA-13A/14A/14B foundation workflows passed but acceptance registers have not established inherited property/configuration coverage. Full transitive acceptance is held. No production files or central registers were changed.
