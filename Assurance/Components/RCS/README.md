# Rijndael Cipher Stream (RCS) | QSA-04 cryptographic assurance

RCS protects a stream of records. The sending and receiving applications must agree on where each call ends and when to check the authentication tag.

The tested implementations agreed with the reference across 26 profiles. The native record covers 260 named group executions. Use the measured profile and record schedule. The separate model results retain their assumptions and establish no general correspondence to compiled code.

[Methods, results and conclusion](../../../Assurance-Reports/Components/RCS.md) · [Qualification decision](../../qualification-status.json#L290)

**Status: implementation qualification complete across 26 evaluated profiles; design and compiled-code evidence consolidated.**

[QSC Assurance catalogue](../../README.md) · [Machine-readable catalogue](../../index.json) · [RCS test and archive index](Results/README.md) · [Extended analytical review](Extended-Analysis/README.md).

QRCS Corporation, December 2026. RCS is QRCS's authenticated Rijndael-256 cipher stream, developed by John G. Underhill. It combines 256-bit-block counter-mode encryption, cSHAKE-derived round keys and integrated KMAC authentication. RCS-256 and RCS-512 use 32- and 64-byte keys and tags, respectively; both use 32-byte blocks and nonces. Default rounds are 14/21; extended rounds are 22/30. Both use full 24-round KMAC. The compile-time profiles are distinct. The 512-bit cSHAKE/KMAC construction is a QSC extension.

## Qualification summary

Rijndael Cipher Stream (RCS): Implementation and supplemental qualification complete; design and compiled-code evidence consolidated. Evaluated scope: RCS-256/512; default 14/21 and extended 22/30 rounds; authenticated scalar, AES-NI, VAES and ARM profiles.

## 1. Technology and implementation

RCS is an authenticated Rijndael-based stream construction, with separately evaluated default and extended round profiles.

Production baseline: [6b9f223b84b0614557d4051892786a0fcdbaa914](https://github.com/QRCS-CORP/QSC/commit/6b9f223b84b0614557d4051892786a0fcdbaa914). Qualification covers authenticated operation, caller-owned independent contexts, one-shot and incremental transforms, AAD, exact in-place operation and nonce export. Counter ranges must be disjoint per key and customization; the source specifies a cumulative payload ceiling of UINT64_MAX - 41 bytes per initialization. Non-final decrypted output must be quarantined. See [source](https://github.com/QRCS-CORP/QSC/blob/6b9f223b84b0614557d4051892786a0fcdbaa914/Source/QSC/rcs.c) and [API](https://github.com/QRCS-CORP/QSC/blob/6b9f223b84b0614557d4051892786a0fcdbaa914/Source/QSC/rcs.h).

| Qualification campaign | Successful jobs | Run |
|---|---:|---|
| Consolidated implementation | 31 | [48855734450](https://github.com/QRCS-CORP/QSC/actions/runs/48855734450) |
| Formal and dynamic analysis | 13 | [48726682448](https://github.com/QRCS-CORP/QSC/actions/runs/48726682448) |
| Performance | 8 | [48728017571](https://github.com/QRCS-CORP/QSC/actions/runs/48728017571) |
| Selected qualification | 2 | [48725461410](https://github.com/QRCS-CORP/QSC/actions/runs/48725461410) |
| Targeted closeout | 5 | [49020494824](https://github.com/QRCS-CORP/QSC/actions/runs/49020494824) |

Campaign counts overlap; historical repetitions and the unsupported VAES-512 attempt remain explicitly superseded.

## 2. Test methodology and acceptance criteria

Known-answer and independent reference comparisons, native release/instrumented builds, timing, bounded and relational verification, fuzz/concurrency, performance and design review.

Reference agreement, statistical measurements, model-scoped verification and design analysis are separate evidence disciplines.

## 3. Execution environment

The 26 compiler/backend/round profiles cover scalar and hardware-accelerated implementations. Exact platform, runner and source identities remain in the [execution register](Results/README.md).

## 4. Results by discipline

| Metric | Result |
|---|---:|
| Original compiler/backend/round profiles | 26 |
| Release and instrumented executions | 52 |
| Frozen known-answer executions | 1,040 |
| Independent reference records | 2,912 |
| Named functional/state groups | 260 |
| Fuzz executions | 200,000 |
| Independent-context concurrent transactions | 2,048 |
| Target timing observations | 7,998,240 |
| Maximum target absolute t statistic | 4.297904 |
| CBMC target executions | 6 |
| CBMC successful target property-check outcomes | 38,838 |
| BINSEC relational target executions | 4 |
| Reference algebra obligations | 4 |
| Z3 arithmetic/key-slice obligations | 9 |
| Performance profiles | 6 |
| Supplemental negative-path test executions | 8 |
| Supplemental MSVC release-symbol builds | 2 |

GCC, Clang and MSVC builds cover scalar, x86 AES-NI/VAES and ARM crypto paths as recorded in the profile matrix. Independent Python reference fixtures and frozen KATs accompany native functional tests. Sanitizer instrumentation and GCC analyzer results are retained. Dudect target observations did not detect a difference in the recorded scalar experiments; controls qualified. CBMC and BINSEC findings apply only to their recorded harnesses, bounds and runtime models. See the per-test and execution records for exact flags, commands, logs, versions, measured results and performance values. Coverage is a scalar metric, not an all-backend or all-path theorem.

### Performance

Recorded GCC hosted-runner medians for authenticated encryption (MiB/s), with default and extended round profiles kept distinct. These are workload-specific observations, not cross-host hardware rankings.

| Backend | RCS-256 default | RCS-256 extended | RCS-512 default | RCS-512 extended |
|---|---:|---:|---:|---:|
| Scalar | 77.036 | 56.012 | 51.654 | 40.238 |
| AES-NI | 396.384 | 361.862 | 230.104 | 215.609 |
| VAES-256 | 296.465 | 259.766 | 160.475 | 147.663 |
| VAES-512 | 389.822 | 367.635 | 210.555 | 201.781 |
| ARM | 188.102 | 153.095 | 123.418 | 105.618 |
| ARM preconvert | 187.835 | 152.851 | 123.582 | 105.556 |

[256-bit encryption measurements](Results/Tests/QSA-RCS-PERF-256-ENCRYPT.json) · [512-bit encryption measurements](Results/Tests/QSA-RCS-PERF-512-ENCRYPT.json) · [256-bit initialization/disposal measurements](Results/Tests/QSA-RCS-PERF-256-INITIALIZE.json) · [512-bit initialization/disposal measurements](Results/Tests/QSA-RCS-PERF-512-INITIALIZE.json). Raw records provide the compiler, profile, individual samples and binary identities.

## 5. Technical assessment

### Final technical security assessment

RCS is a well-designed and rigorously engineered authenticated encryption with associated data (AEAD) construction. Its security architecture combines the 256-bit Rijndael block permutation, cSHAKE key expansion, counter-mode encryption and full-round KMAC authentication. The design is cryptographically coherent, and the accumulated mathematical, implementation and machine-code evidence supports a positive technical assessment of its confidentiality and authenticity objectives under the specified primitive-security assumptions and operating requirements.

| Assessment area | Technical conclusion | Supporting evidence |
|---|---|---|
| Mathematical design | The reference round is a permutation for each fixed round key. The S-box is bijective, ShiftRows is a permutation, and all 69 square minors of the MixColumns matrix are nonzero, establishing an MDS branch number of five. | [Round algebra](Results/Tests/RCS-P01-ROUND.json) · [S-box](Results/Tests/RCS-P01-SBOX.json) · [ShiftRows](Results/Tests/RCS-P01-SHIFT.json) · [Diffusion](Results/Tests/RCS-P03-MDS.json) |
| Key derivation and state | cSHAKE-derived cipher and MAC key material occupy nonoverlapping output ranges in all four round/key profiles. Selected counter arithmetic and exhaustion properties are verified within the mathematical model. Joint pseudorandomness is a security assumption, not a consequence of nonoverlap. | [Key-slice model](Results/Tests/RCS-P06-64-30.json) · [Arithmetic model](Design/Proofs/counter_model.py) · [Design reconciliation](Design/RECONCILIATION.md) |
| Implementation correctness | Across 26 compiler/backend/round profiles, the 52 release and instrumented executions completed successfully, including 1,040 frozen known-answer case executions and 2,912 independent reference-record executions. | [RCS-256 KATs](Results/Tests/QSA-RCS-FUNC-001.json) · [RCS-512 KATs](Results/Tests/QSA-RCS-FUNC-002.json) · [Reference agreement](Results/Tests/QSA-RCS-FUNC-003.json) |
| Authentication enforcement | Finalized decryption verifies authentication before transforming the current ciphertext. Supplemental negative-path tests establish rejection and state disposal for both key sizes and round profiles. Non-final decrypted output must remain quarantined until successful final authentication. | [RCS-256 rejection](Results/Tests/QSA-RCS-NEG-003.json) · [RCS-512 rejection](Results/Tests/QSA-RCS-NEG-004.json) · [Semantic review](Analysis/CLOSEOUT-STATUS.md) |
| Security engineering | Instrumented qualification, two GCC analyzer runs with zero reported warnings, 200,000 fuzz executions, 2,048 independent-context transactions and 984/984 combined scalar source-line coverage per round profile provide complementary positive evidence of implementation robustness. | [Static analysis](Results/Tests/QSA-RCS-STATIC-001.json) · [Fuzz](Results/Tests/QSA-RCS-FUZZ-001.json) · [Concurrency](Results/Tests/QSA-RCS-THREAD-001.json) · [Coverage](Results/coverage.json) |
| Timing and machine-code assurance | Eight scalar timing targets reported no timing difference detected across 7,998,240 observations, with maximum absolute t-statistic 4.297904 and qualified controls. Four selected BINSEC targets returned secure within their relational models. The semantic review also records straight-line scalar S-box computation and finalized authentication decision inspection. | [Timing RCS-256](Results/Tests/QSA-RCS-CT-2.json) · [Timing RCS-512](Results/Tests/QSA-RCS-CT-3.json) · [BINSEC RCS-256](Results/Tests/QSA-RCS-BINSEC-001.json) · [BINSEC RCS-512](Results/Tests/QSA-RCS-BINSEC-002.json) · [Semantic review](Analysis/CLOSEOUT-STATUS.md) |
| Bounded verification | Six CBMC target executions completed with 38,838 successful target property-check outcomes, supporting the recorded erasure and bounded transform contracts. | [CBMC target 1](Results/Tests/QSA-RCS-CBMC-001.json) · [CBMC target 2](Results/Tests/QSA-RCS-CBMC-002.json) · [CBMC target 3](Results/Tests/QSA-RCS-CBMC-003.json) |

**Overall assessment.** QSA-04 provides substantial convergent evidence for RCS implementation correctness, authentication enforcement, arithmetic correctness, memory safety within the evaluated scope, and resistance to the timing leakage examined by the campaign. The qualified configurations demonstrate consistent results across independently implemented reference computations and multiple compiler and acceleration profiles. The architecture follows the established Encrypt-then-MAC approach, with key derivation and wide-block counter processing providing a sound basis for the conditional single-call security argument.

The confidentiality and integrity conclusions apply under the stated profile-specific primitive assumptions, disjoint counter ranges, unambiguous admitted transcript framing, and authenticated plaintext-release requirements. The extended analytical review strengthens the design assessment with conservative active-S-box and individual differential/linear trail bounds for all four profiles, a conditional fixed-framing construction-security argument and expanded semantic binary evidence. Aggregate cryptanalytic bounds, the real online chained-authentication reduction and complete interprocedural machine-code noninterference remain open. The positive design and engineering assessment is therefore distinct from final formal-design acceptance or an unconditional security theorem. [Design reconciliation](Design/RECONCILIATION.md) · [Claim register](Results/claims.json) · [Recorded applicability](Results/applicability.json).

### Extended analytical review

The [extended analytical review](Extended-Analysis/README.md) consolidates the additional QSA-04 research and retained-binary assessment. It records the following positive findings:

| Area | Extended result |
|---|---|
| Quantitative cryptanalysis | At least 80, 126, 130 and 180 active S-boxes for RCS-256 default, RCS-512 default, RCS-256 extended and RCS-512 extended, respectively. Individual differential characteristic and linear trail bounds are derived under their stated models. |
| Stateful construction security | Conditional confidentiality and first-fresh-forgery reductions for an agreed framing model, together with a separate ideal-permutation state-chain submodel. |
| Original release binaries | All 26 release identities reconciled; 116,321 ELF instruction-byte rows and 486,840 bytes matched; 912 named function instances indexed. |
| MSVC release provenance | 46/46 mapped RCS/dependency intervals byte-identical per profile, including both original optimized release binaries. |
| Compiled security primitives | Eight comparison variants and five secure-erasure variants reviewed across all original release profiles; no content-dependent comparison early exit identified in the examined leaves, and zero stores retained. |

The original analytical supplement and its results are integrated without alteration. Its [author-review disposition](AUTHOR-REVIEW-STATUS.json) remains in force, and the detailed [review summary](Extended-Analysis/README.md#4-acceptance-disposition) distinguishes completed scoped findings from outstanding formal and transitive obligations.

## 6. Evidence and reproduction

* [Primary archives and execution index](Results/README.md), [artifact register](Results/artifacts.json), [supplemental register](Results/supplemental-artifacts.json).
* [Result index](Results/results.json), [individual test records](Results/Tests), [claims](Results/claims.json), [coverage](Results/coverage.json), [applicability](Results/applicability.json), [dependencies](Results/dependency-map.json).
* [Semantic review](Analysis/CLOSEOUT-STATUS.md), [design reconciliation](Design/RECONCILIATION.md), [integrity manifest](SHA256SUMS).
* [Extended analytical review](Extended-Analysis/README.md), [original review handoff](AUTHOR-REVIEW.md), [review status](AUTHOR-REVIEW-STATUS.json), [review integrity manifest](REVIEW-SHA256SUMS).
* [Central integration handoff](INTEGRATION-HANDOFF.json).

All archive digests and internal manifests were checked before component publication. The [integration source](https://github.com/QRCS-CORP/QSC/commit/f12f377271481e325e2c2d1a5511e1a521400442) preserves the exact pre-integration component package. Original primary bytes are retained unchanged; compact logs and raw results are directly browsable. The central owner integrates only accepted claims and updates the shared catalogue. No production source or existing qualification harness was altered. The historical design papers are preserved, with revision and author approval outstanding for their current-profile claims.
