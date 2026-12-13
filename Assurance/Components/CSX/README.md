# CSX cryptographic assurance | QSA-05A

**Status: positive scoped implementation and mathematical results; evidence consolidation and final analytical acceptance pending.**

CSX-512 is QRCS's original ChaCha-derived authenticated stream cipher with a 1024-bit ARX state, 512-bit input key, 128-bit counter, 20 or 40 cipher rounds, cSHAKE-512-derived cipher/MAC material and full 24-round KMAC-512 authentication with a 512-bit tag. Original design and research: John G. Underhill.

[Source baseline](https://github.com/QRCS-CORP/QSC/commit/023889ab3573c1be6fb4bb340aa5bbe59f4fa407) · [Qualification revision](https://github.com/QRCS-CORP/QSC/commit/790011eb05074eb730762c8672cc06242c7370d7) · [Campaign](https://github.com/QRCS-CORP/QSC/actions/runs/49054036048) · [Job and artifact register](Results/retention-inventory.json)

## Technical security assessment (interim)

The CSX architecture is cryptographically coherent: a reversible ARX mixing core, secret-keyed feed-forward keystream, disjoint derived-key extraction intervals and Encrypt-then-MAC ordering form a well-motivated design. The completed implementation matrix provides strong positive evidence for functional correctness across scalar, AVX2, AVX-512 and ARM64 implementations and both round profiles. The independent reference includes the frozen chained vectors, counter carry, SIMD boundaries and exact in-place agreement. Instrumentation, bounded contracts, timing controls and mathematical checks provide complementary evidence within their evaluated configurations.

The expanded review confirms empirical diffusion near the 512-bit mean for both profiles and exact bounded counter and key-slice properties. The historical design paper's fresh-context security argument is retained; the current proof model must address the actual keyed feed-forward function and retained authentication state. A positive design assessment is distinct from completion of the profile-specific cryptanalytic, real chained-authentication and transitive binary proof obligations. [Design reconciliation](Design/RECONCILIATION.md) · [Initial semantic review](Analysis/SEMANTIC-REVIEW.md).

## Recorded execution snapshot

| Discipline | Outcome |
|---|---|
| Implementation matrix | 22/22 jobs successful; 44 release/instrumented executions |
| Known-answer records | 88 frozen chained record executions across 44 builds |
| Independent reference | 1,232 record executions across 44 builds |
| Named functional and state groups | 220 group executions |
| Timing | 4/4 jobs successful; 7,998,240 target observations; maximum absolute target t-statistic 2.796936308142 |
| CBMC | 4/4 jobs successful; selected erasure and one-byte contracts |
| BINSEC | 0/2 successful at snapshot; outstanding jobs remain separately tracked |
| Fuzz and concurrency | 4/4 jobs successful at snapshot |
| Performance | 4/5 jobs successful; AVX-512 benchmark host lacks required ISA features |
| Design | 1/1 successful; 512 inverse trials, 32,768 empirical diffusion observations, three exact integer-model obligations |
| Primary artifacts | 40 available at snapshot, including unsuccessful infrastructure record; archive verification pending for full set |

Counts describe executed profiles and repeated observations, not unique test totals. The target timing results are statistical screens, not general constant-time proofs. The failed performance job does not invalidate the successful AVX-512 implementation qualification.

## Qualification infrastructure

[Campaign configuration](Configurations/campaign.json) · [Independent reference](References/reference.py) · [Functional runner](Runners/qualify.py) · [Timing](Runners/timing.py) · [CBMC](Configurations/cbmc.json) · [BINSEC](Configurations/binsec.json) · [Fuzz/concurrency](Runners/dynamic.py) · [Performance](Runners/performance.py) · [Mathematical model](Design/Proofs/model.py) · [Original workflow](../../../.github/workflows/assurance-csx.yml)

## Acceptance

The remaining BINSEC results, targeted AVX-512 measurement, full artifact reconciliation, quantitative cryptanalysis, chained-state proof and interprocedural machine-code assessment remain open. The central Assurance catalogue is not changed until the component acceptance and integration handoff. No production code or prior evidence has been modified.
