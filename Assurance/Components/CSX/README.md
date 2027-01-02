# CSX cryptographic assurance | QSA-05A

CSX encrypts data in successive calls and authenticates the selected record history. A receiver needs the same round profile, record boundaries and verification points as the sender.

All 42 jobs passed. The comparison covered 220 named group executions across 22 implementation profiles using the two evaluated round counts. The 20-round and 40-round profiles have separate operating requirements. The design report and executable results answer different questions.

[Methods, results and conclusion](../../../Assurance-Reports/Components/CSX.md) · [Qualification decision](../../qualification-status.json#L321)

**Status: implementation qualification complete across all 22 compiler/backend/round profiles; analytical and design results consolidated.**

CSX-512 is QRCS's original ChaCha-derived authenticated stream cipher with a 1024-bit ARX state, 512-bit input key, 128-bit counter, 20 or 40 cipher rounds, cSHAKE-512-derived cipher/MAC material and full 24-round KMAC-512 authentication with a 512-bit tag. Original design and research: John G. Underhill.

[Source baseline](https://github.com/QRCS-CORP/QSC/commit/023889ab3573c1be6fb4bb340aa5bbe59f4fa407) · [Qualification revision](https://github.com/QRCS-CORP/QSC/commit/790011eb05074eb730762c8672cc06242c7370d7) · [Campaign](https://github.com/QRCS-CORP/QSC/actions/runs/49054036048) · [Job and artifact register](Results/retention-inventory.json)

## Qualification summary

CSX-512 completed all 42 intended qualification jobs. The evaluated configurations cover the default 20- and extended 40-round profiles on scalar, AVX2, AVX-512 and ARM64 implementations.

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
| Performance | 5/5 backend measurements completed |
| Design | 1/1 successful; 512 inverse trials, 32,768 empirical diffusion observations, three exact integer-model obligations |
| Primary artifacts | 43 retained archives; 807 internal manifest entries verified |

The timing targets remained below the registered detection threshold. The counts distinguish executed profiles, repeated observations and distinct model properties.

### Extended analytical evidence

The retained-release inventory reconciles all 22 original binary identities, with 79,816 ELF instruction-byte rows and 334,990 bytes matched across 20 Linux release profiles. The two original MSVC release maps contain the named transform, comparison and erasure symbols. The expanded leaf review covers all 22 original release profiles: 1,276 recognized leaf instruction-byte rows and 4,934 bytes matched, eight distinct comparison implementations and five erasure implementations inspected. The comparison bodies accumulate differences across the full public extent; the erasure bodies retain zero stores. The [per-profile record](Results/Tests/QSA-CSX-BINARY-001.json) distinguishes these scoped findings from a transitive proof.

[Release inventory](Analysis/release-inventory.json) · [Semantic review](Analysis/SEMANTIC-REVIEW.md) · [Design reconciliation](Design/RECONCILIATION.md) · [Primary evidence index](Results/README.md) · [Claim register](Results/claims.json) · [Applicability](Results/applicability.json) · [Coverage](Results/coverage.json) · [Performance](Results/performance.json) · [Integrity manifest](SHA256SUMS)

## 5. Technical assessment

### Final technical security assessment

The CSX architecture is cryptographically coherent: a reversible ARX mixing core, secret-keyed feed-forward keystream, disjoint derived-key extraction intervals and Encrypt-then-MAC ordering form a well-motivated design. The completed implementation matrix provides strong positive evidence for functional correctness across scalar, AVX2, AVX-512 and ARM64 implementations and both round profiles. The independent reference includes the frozen chained vectors, counter carry, SIMD boundaries and exact in-place agreement. Instrumentation, bounded contracts, timing controls and mathematical checks provide complementary evidence within their evaluated configurations.

The expanded review establishes modeled counter arithmetic and disjoint key-slice properties and measures diffusion over 32,768 observations, with mean changed-bit counts of 512.108765 and 511.809448 for the 20- and 40-round profiles respectively. The reversible ARX core and keyed feed-forward keystream function are treated as distinct mathematical objects. The [design reconciliation](Design/RECONCILIATION.md) states the construction-security argument in terms of a keyed counter-to-keystream PRF and online authentication for the retained KMAC state. Its quantitative primitive-advantage estimates and general chained-state security reduction remain analytical questions; the [semantic review](Analysis/SEMANTIC-REVIEW.md) identifies the inspected compiled leaves and scope of the two relational targets.

The completed qualification establishes functional reference correspondence, lifecycle behavior, clean instrumented execution and the recorded bounded, relational and diffusion properties across the evaluated CSX profiles.

### Acceptance

All 42 intended jobs completed successfully, including all five backend performance measurements. The [QSC Assurance catalogue](../../README.md) integrates the registered implementation and analytical evidence. Exact compiler, binary, model and execution identities are retained in the linked records.

## 6. Evidence and reproduction

[Extended analytical summary](Extended-Analysis/README.md) · [Leaf-variant evidence](Analysis/leaf-review.json) · [Design argument](Design/RECONCILIATION.md#conditional-construction-security-statement).

### Qualification infrastructure

[Campaign configuration](Configurations/campaign.json) · [Independent reference](References/reference.py) · [Functional runner](Runners/qualify.py) · [Timing](Runners/timing.py) · [CBMC](Configurations/cbmc.json) · [BINSEC](Configurations/binsec.json) · [Fuzz/concurrency](Runners/dynamic.py) · [Performance](Runners/performance.py) · [Mathematical model](Design/Proofs/model.py) · [Original workflow](../../../.github/workflows/assurance-csx.yml)
