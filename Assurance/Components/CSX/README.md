# CSX cryptographic assurance | QSA-05A

**Status: implementation qualification and primary-evidence consolidation complete; scoped positive technical assessment; full formal-design and transitive semantic acceptance held.**

CSX-512 is QRCS's original ChaCha-derived authenticated stream cipher with a 1024-bit ARX state, 512-bit input key, 128-bit counter, 20 or 40 cipher rounds, cSHAKE-512-derived cipher/MAC material and full 24-round KMAC-512 authentication with a 512-bit tag. Original design and research: John G. Underhill.

[Source baseline](https://github.com/QRCS-CORP/QSC/commit/023889ab3573c1be6fb4bb340aa5bbe59f4fa407) · [Qualification revision](https://github.com/QRCS-CORP/QSC/commit/790011eb05074eb730762c8672cc06242c7370d7) · [Campaign](https://github.com/QRCS-CORP/QSC/actions/runs/49054036048) · [Job and artifact register](Results/retention-inventory.json)

## Qualification summary

CSX authenticated stream cipher: All 42 intended jobs completed after targeted infrastructure retry; scoped evidence integrated; full formal-design and transitive acceptance held. Evaluated scope: CSX-512; default 20 and extended 40 rounds; scalar, AVX2, AVX-512 and ARM64 profiles.

## 1. Technology and implementation

CSX is an authenticated ARX stream construction with separate default and extended round profiles.

The qualified round profiles and key/state architecture are described in the introduction.

## 2. Test methodology and acceptance criteria

Frozen chained vectors, independent reference comparisons, native and instrumented execution, timing, selected bounded/relational verification, dynamic tests, performance and mathematical analysis.

Reference agreement, statistical measurements, model-scoped verification and design analysis are separate evidence disciplines.

## 3. Execution environment

The 22 scalar, AVX2, AVX-512 and ARM64 implementation profiles cover both round configurations. Exact platform, runner and source identities remain in the [execution register](Results/README.md).

## 4. Results by discipline

| Discipline | Outcome |
|---|---|
| Implementation matrix | 22/22 jobs successful; 44 release/instrumented executions |
| Known-answer records | 88 frozen chained record executions across 44 builds |
| Independent reference | 1,232 record executions across 44 builds |
| Named functional and state groups | 220 group executions |
| Timing | 4/4 jobs successful; 7,998,240 target observations; maximum absolute target t-statistic 2.796936308142 |
| CBMC | 4/4 jobs successful; 19,344 successful target property-check outcomes |
| BINSEC | 2/2 target executions verified; positive and negative controls qualified |
| Fuzz and concurrency | 200,000 fuzz executions; 1,024 independent-context transactions |
| Performance | 5/5 backend measurements completed, including the targeted AVX-512 retry |
| Design | 1/1 successful; 512 inverse trials, 32,768 empirical diffusion observations, three exact integer-model obligations |
| Primary artifacts | 43 retained archives; 807 internal manifest entries verified |

Counts describe executed profiles and repeated observations, not unique test totals. The target timing results are statistical screens, not general constant-time proofs. The failed performance job does not invalidate the successful AVX-512 implementation qualification.

### Extended analytical evidence

The retained-release inventory reconciles all 22 original binary identities, with 79,816 ELF instruction-byte rows and 334,990 bytes matched across 20 Linux release profiles. The two original MSVC release maps contain the named transform, comparison and erasure symbols. The expanded leaf review covers all 22 original release profiles: 1,276 recognized leaf instruction-byte rows and 4,934 bytes matched, eight distinct comparison implementations and five erasure implementations inspected. The comparison bodies accumulate differences across the full public extent; the erasure bodies retain zero stores. The [per-profile record](Results/Tests/QSA-CSX-BINARY-001.json) distinguishes these scoped findings from a transitive proof.

[Release inventory](Analysis/release-inventory.json) · [Semantic review](Analysis/SEMANTIC-REVIEW.md) · [Design reconciliation](Design/RECONCILIATION.md) · [Primary evidence index](Results/README.md) · [Claim register](Results/claims.json) · [Applicability](Results/applicability.json) · [Coverage](Results/coverage.json) · [Performance](Results/performance.json) · [Integrity manifest](SHA256SUMS)

## 5. Technical assessment

### Final technical security assessment

The CSX architecture is cryptographically coherent: a reversible ARX mixing core, secret-keyed feed-forward keystream, disjoint derived-key extraction intervals and Encrypt-then-MAC ordering form a well-motivated design. The completed implementation matrix provides strong positive evidence for functional correctness across scalar, AVX2, AVX-512 and ARM64 implementations and both round profiles. The independent reference includes the frozen chained vectors, counter carry, SIMD boundaries and exact in-place agreement. Instrumentation, bounded contracts, timing controls and mathematical checks provide complementary evidence within their evaluated configurations.

The expanded review confirms empirical diffusion near the 512-bit mean for both profiles and exact bounded counter and key-slice properties. The historical design paper's fresh-context security argument is retained; the current proof model must address the actual keyed feed-forward function and retained authentication state. A positive design assessment is distinct from completion of the profile-specific cryptanalytic, real chained-authentication and transitive binary proof obligations. [Design reconciliation](Design/RECONCILIATION.md) · [Semantic review](Analysis/SEMANTIC-REVIEW.md).

The completed qualification supports a positive technical assessment of CSX as a well-engineered authenticated stream-cipher construction. All 22 implementation profiles, selected bounded and relational verification, public-fixture fuzzing and independent-context concurrency completed successfully. The design reconciliation records the conditional security model for the keyed feed-forward function, with the remaining profile-specific and chained-state obligations explicitly held.

### Acceptance

All planned qualification jobs completed successfully, counting the targeted replacement of the unavailable-CPU performance job. The original failed infrastructure record is retained. Profile-specific quantitative cryptanalysis and the security reduction for the actual keyed feed-forward function and chained authentication remain open; complete interprocedural machine-code semantic assessment is held. The scoped evidence is integrated in the [QSC Assurance catalogue](../../README.md). No production code or prior evidence has been modified.

## 6. Evidence and reproduction

[Extended analytical summary](Extended-Analysis/README.md) · [Leaf-variant evidence](Analysis/leaf-review.json) · [Design argument](Design/RECONCILIATION.md#conditional-construction-security-statement).

### Qualification infrastructure

[Campaign configuration](Configurations/campaign.json) · [Independent reference](References/reference.py) · [Functional runner](Runners/qualify.py) · [Timing](Runners/timing.py) · [CBMC](Configurations/cbmc.json) · [BINSEC](Configurations/binsec.json) · [Fuzz/concurrency](Runners/dynamic.py) · [Performance](Runners/performance.py) · [Mathematical model](Design/Proofs/model.py) · [Original workflow](../../../.github/workflows/assurance-csx.yml)
