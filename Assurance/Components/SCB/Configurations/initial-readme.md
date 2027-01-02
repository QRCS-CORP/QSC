# SCB cryptographic assurance preparation

This is the [original preparation record](https://github.com/QRCS-CORP/QSC/blob/6d9730a3d47d14160602e0859dba90ae35f0c2db/Assurance/Components/SCB/Configurations/initial-readme.md), with links adjusted for the published layout. Its status describes the plan before execution. The [completed SCB assessment](../../../../Assurance-Reports/Components/SCB.md) records 30 passing jobs and 104 passing named groups.

**Campaign:** QSA-05B | **Subject:** SHAKE Cost Based Key Derivation Function (SCB-256 and SCB-512) | **Status:** prepared, not executed or accepted.

[QSC assurance overview](../../../README.md) · [Campaign configuration](../Configurations/campaign.json) · [Design preparation](../Design/README.md)

## Source and scope

The proposed immutable source baseline is [8d2ed568276a8009cf4bea8181640ee149c71a46](https://github.com/QRCS-CORP/QSC/commit/8d2ed568276a8009cf4bea8181640ee149c71a46). The inspected SCB C implementation and header Git blob IDs are `1907b7f2f6082e49c47f4a4b6f20bd764718311a` and `5b9bf109c0c1baf57e840446765fea3b0a137715`. The roadmap baseline is `6b9f223b84b0614557d4051892786a0fcdbaa914`; GitHub file queries confirmed identical Git blob identities for the ten inspected SCB and dependency files at both revisions. The [campaign configuration](../Configurations/campaign.json) records both sets of identities. This is file-scoped reconciliation, not repository-wide equivalence. The workflow enforces no changes to Source or CMakeLists.txt relative to the proposed baseline and checks the existing CSX formal runner's blob ID before execution. No production or shared assurance file is included in this overlay.

## Planned qualification

| Discipline | IDs and target scope | Runner or harness |
|---|---|---|
| Functional | QSA-SCB-FUNC-001/002 two frozen known-answer vectors; FUNC-003 ten independent sequences, each with two generations and an update | [Native](../Harness/qualification.c), [oracle](../References/reference.py) |
| State | QSA-SCB-STATE-001 invalid costs/seed length, invalid personalization, disposed output, max-cost initialization | [Native](../Harness/qualification.c) |
| Memory | Release plus ASan/UBSan/LSan on Linux; MSVC ASan; MEM-001/002/003/004 bounded link-wrapped allocation and erasure | [Allocation](../Harness/allocation.c) |
| Static and coverage | GCC analyzer and gcov line/branch data by backend; actual diagnostics and uncovered paths require review | [Native runner](../Runners/qualify.py) |
| Timing | CT-001/002 initialization/update, CT-003/004 full generation at 1 MiB; controls separate, 1,000,000 inexpensive target observations vs 10,000 reduced-sample generation observations; threshold 10 predeclared | [Timing](../Harness/timing.c) |
| Formal | BMC-001 disposed context and output rejection; BINSEC-001/002 fixed-parameter scalar initialization/update; separate positive/negative controls | [Formal configuration](../Configurations/formal.json) |
| Dynamic | FUZZ-001 10,000 bounded lifecycle fuzz executions; THREAD-001 16 independent concurrent transactions and serial comparisons | [Fuzz](../Harness/fuzz.c), [concurrency](../Harness/concurrency.c) |
| Performance | PERF-001/002, nine wall-time samples per seed/cost profile, one warmup; bounded 1–2 MiB and 1–2 CPU iterations | [Performance](../Harness/performance.c) |
| Design | DES-001 exact public cost arithmetic and index mapping, source review; full design review pending | [Cost model](../Design/cost_model.py) |

The 13 native profiles include GCC 14 and Clang 18 x86 scalar/AVX/AVX2/AVX-512 and ARM64 scalar/NEON, plus MSVC scalar. These describe build configurations for the SCB dependency paths, not separate SCB implementations. ISA gates reject unsupported CPU profiles. Windows SIMD execution, native ARM timing, full-workspace CBMC/BINSEC, complete semantic disassembly review and complete design-analysis acceptance are not included in the current prepared scope. The fuzz campaign is restricted to bounded parameter/lifecycle operations; full-cost generation is covered by native reference/allocator tests, not by the fuzz oracle. No claims or results are accepted yet.

## Reproduction and retention

Use the component-only assurance branch `assurance/qsa-05b-scb`. Commit all files in this overlay together on the proposed source baseline; the unique [workflow](https://github.com/QRCS-CORP/QSC/blob/4cfb9f39ff06a326bd16cec7f8c167a167b06d47/.github/workflows/assurance-scb.yml) launches on a push changing its own file. The preflight checks source identity, Python syntax, selected C syntax and the independent reference cross-check before scheduling the remaining jobs. Tools are version-selected and their output retained; the reference pins PyCryptodome 3.23.0, the timing harness pins Dudect to `dc269651fb2567e46755cfb2a13d3875592968b5`, and formal configurations specify CBMC 6.8.0 and BINSEC 0.11.3. The independent oracle uses generic cSHAKE_XOF functionality inspected at the pinned version. The package wheel hashes are not independently pinned; record the actual downloaded dependency identities on execution.

Retain all job artifacts, including failures and controls, with exact run and job identities, binary hashes, command logs and integrity manifests. A successful Actions job is not evidence acceptance. Review static diagnostics, measured timing statistics, coverage, formal tool completion, semantic machine code, reference agreement, and applicability before creating accepted results/claim registers and the final technical security assessment. Publish durable original artifacts before expiry through the central integration owner. No final technical security assessment or accepted test totals are asserted in this preparation document.
