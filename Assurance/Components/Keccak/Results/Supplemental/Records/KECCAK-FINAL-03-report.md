# QSC Assurance — KECCAK-FINAL-03
## Test coverage and formal verification gap analysis

**Disposition: Completed. Historical QSA-01E scalar observations reconciled; supplemental qualification and analytical closeout obligations identified.**

The evidence review retained the original SHA3, SHAKE, cSHAKE and KMAC qualification results. No failing production result or discrepancy was established by the record and artifact checks in this stage. The remaining work concerns configuration-specific evidence, coverage disposition and scoped analytical acceptance. No production repair, test change or runner dispatch was performed.

Historical source: `9f152147ba5cec62b443753dad9df3e1886da880`  
Release source inspected in FINAL-02: `14d2dc39f796b82a447325c2654658ba543cba12`

## 1. Evidence reconciliation

| Verification | Outcome |
|---|---:|
| Original campaign archives rechecked | 19 |
| Raw result records reconciled | 23 |
| Stable test IDs | 165 |
| Indexed executions | 231 |
| Raw result artifact-member hash comparisons | 834 |
| Indexed primary evidence member links | 290 |
| Record/member audit checks passed | 2,157 |
| Failed record/member audit checks | 0 |
| Reference fixture files independently regenerated and matched | 16 |
| Timing traces: filter-aware class and batch counts matched | 33 |

Every execution was reconciled against its original retained artifact, raw result, applicable member link, workflow/assurance/source provenance and discipline-specific observation. The 2,157 audit assertions are metadata, hash, log and outcome checks, not additional cryptographic test cases. Artifact digest and link comparisons may repeat a member shared by multiple stable test records. The original evidence remains unchanged.

| Component | Stable IDs | Executions | Named functional groups/build | Release + ASan/UBSan case count* |
|---|---:|---:|---:|---:|
| SHA3 | 31 | 46 | 12 | 534 |
| SHAKE | 47 | 67 | 18 | 4,704 |
| CSHAKE | 35 | 44 | 9 | 18,228 |
| KMAC | 52 | 74 | 20 | 11,092 |
| **Total** | **165** | **231** | **59** | **34,558** |

*The historical case count is the registered deterministic matrix count; the archived executable logs report the 118 named functional group executions, not all subcases as separate log lines. All 118 group outcomes agree with their corresponding release and sanitizer logs and exit statuses. The test register retains 24 distinct measurement/formal control IDs and 28 control executions separately from the production target counts.

## 2. Independent reference and functional scope

All 16 public reference-vector files were regenerated locally using the exact archived Python generators from the four respective historical assurance revisions. All generator hashes matched the raw qualification result records and every regenerated fixture matched its original bytes. These were reference-only computations, not new QSC execution.

| Subject | Fixtures | Existing demonstrated functional scope |
|---|---:|---|
| SHA3 | 4/4 | Compact/unrolled standard permutation, standard digest vectors and QSC SHA3-128 extension; empty input, rate boundaries, multi-block input, streaming, disposal |
| SHAKE | 3/3 | Variable-length output, one-shot and incremental matrices, repeated block continuation, fragmentation and x4/x8 scalar fallback |
| CSHAKE | 6/6 | Name/customization/message/output matrix, empty name/customization comparison to SHAKE, block continuation and separately modeled direct-state update |
| KMAC | 3/3 | Standard fixed-output known-answer samples; independent keyed/customized fixed output and KMACXOF matrices; incremental and fragmented update; x4/x8 scalar fallback |

The FIPS 202 validation scope includes the exposed SHA3-256/512 and SHAKE128/256 byte-oriented interfaces. SHA3-128, SHAKE512, cSHAKE512 and KMAC/KMACXOF512 are QSC extension parameter sets, not NIST-standard variants. The reference generators verify SHA3 and SHAKE standardized variants against Python hashlib; cSHAKE checks the two embedded NIST examples and the empty-domain SHAKE equivalence; KMAC checks the two embedded NIST fixed-output examples. The published NIST example results were independently checked against the embedded expectations. The QSC extension fixtures are attributed to the independent lane-indexed model, not claimed as NIST validations.

Additional local reference-only checks: NIST KMACXOF examples 1 and 4 matched the archived KMAC reference model. They supplement reference provenance and do not represent newly executed QSC known-answer tests.

## 3. Source coverage — independently recomputed

The five original GCC 14.2.0 gcov JSON archives were reprocessed. The selected-function counts matched every recorded result, including the earlier SHA3 static campaign. The four primary gcov artifacts additionally had identical instrumented function and line keys and identical branch metadata/layout. A union of hit observations across these four matching scalar builds therefore has a defensible exact denominator.

| Metric | Executed | Instrumented | Coverage |
|---|---:|---:|---:|
| Functions | 61 | 61 | 100.00% |
| Lines | 3,266 | 3,273 | 99.79% |
| Branches | 828 | 1,464 | 56.56% |

This is whole **compiled scalar sha3.c** coverage, not just the selected exported-function list from FINAL-02. It includes every compiled function in the matched gcov inventory. Noncompiled SIMD/native-platform branches are not counted in the scalar denominator.

| Function family | Hit/total lines | Hit/total branches |
|---|---:|---:|
| Shared Keccak | 2,657/2,664 | 198/296 |
| SHA3 | 62/62 | 24/42 |
| SHAKE | 195/195 | 181/344 |
| cSHAKE | 84/84 | 80/118 |
| KMAC | 268/268 | 345/664 |

Seven instrumented scalar lines and 636 branch observations remain outside the combined hit set. A coverage obligation is not a test failure. The closeout must distinguish supported contract paths, valid boundary/error handling and alternative/defensive branches, with rationale or targeted tests as appropriate. Coverage assertions for native backends require separate instrumentation.

## 4. Dynamic analysis and control qualification

All four subjects have historical GCC 14 scalar release and ASan/UBSan builds, with 59 named groups passing in each build mode. The sanitizer builds record address and undefined-behavior instrumentation, fatal sanitizer diagnostics and successful execution. Their retained logs contain no sanitizer diagnostic. MSVC ASan and applicable native/backend-specific sanitizer coverage remain separate platform obligations. No dedicated fuzz result was identified among the 165 indexed tests; review actual supported buffer and lifecycle contracts and recover or add proportionate robustness evidence only where required.

Two SHA3 GCC analyzer results independently record a clean source analysis. Each positive analyzer control produced one warning and each negative control and analyzed SHA3 translation-unit log contained zero diagnostics. SHAKE, cSHAKE and KMAC use the same source-specific inherited result; it is not a declaration of whole-library static diagnostic coverage.

## 5. Statistical timing assurance

| Subject | Production targets | Retained observations after Dudect filtering | Selected-test observations | Max reported terminal absolute t |
|---|---:|---:|---:|---:|
| SHA3 | 4 | 3,999,120 | 3,987,612 | 3.372075 |
| SHAKE | 7 | 6,998,460 | 4,547,891 | 2.145702 |
| CSHAKE | 6 | 5,998,680 | 5,013,797 | 3.730848 |
| KMAC | 8 | 7,998,240 | 5,019,561 | 2.416719 |
| **Total** | **25** | **24,994,500** | **18,568,861** | **3.730848** |

The recorded procedure used equal public lengths within each two-class experiment, 50,000 measurements per batch, one calibration/warm-up batch, a maximum of 21 batches, and the pinned Dudect threshold of 10. One repetition per registered target was recorded. Positive synthetic measurement controls exceeded the threshold as intended; negative controls and all 25 production samples remained below it. The maximum terminal statistic and progress-log maxima are distinguished: the largest printed production progress statistic was 4.29, also below threshold.

Every raw trace hash and all 33 raw batch/class counts were independently checked. The pinned Dudect header was retrieved at its recorded Git commit, and its SHA-256 matched the four timing records. Applying the original filter reproduced each class count exactly. Selected-test statistics were reconciled to the terminal logs; exact independent replay of the cropped/selected statistic requires the omitted calibration thresholds or warm-up state. Retain that metadata in future timing artifacts. Screening results are accepted under their recorded conditions, not as a universal timing guarantee.

All exact measurement executables matched the recorded digests. The timing campaigns also include a separate retained binary inventory. Those inventories match their cited earlier analysis executables; they are not the distinct timing executables. This distinction is preserved in the register.

## 6. Bounded formal verification

| Subject | CBMC verified targets | Successful property-check outcomes | BINSEC verified targets |
|---|---:|---:|---:|
| SHA3 | 4 | 19,080 | 2 |
| SHAKE | 7 | 34,644 | 7 |
| CSHAKE | 6 | 30,066 | 6 |
| KMAC | 8 | 40,200 | 8 |
| **Total** | **25** | **123,990** | **23** |

CBMC 6.8.0 qualification records use the recorded bounded C model, valid allocated buffers and target-specific public configurations. All 25 production solver JSON logs contain successful terminal status with zero failed or other property outcomes. Raw property counts match the registered results. The recorded command settings request unwinding assertions, bounds, pointer, arithmetic and shift checks; configured bounds are 202 for SHA3 and 520 for the other three campaigns. Successful check outcomes are aggregated across targets, not counted as unique mathematical theorems. Expected counterexample and clean controls were reconciled.

BINSEC 0.11.3 relational analysis completed all 23 registered production targets in their exact recovered scalar executables. Each verified result was reconciled to the terminal log, reported memory/control-flow checks, and exploration statistics. No production result contained an unresolved exploration or unknown instruction result in the recorded model. The SHAKE and KMAC initial/final selections combine complementary target IDs; repeated controls are not counted twice as production targets. Expected positive and negative control outcomes matched the records.

The verified scopes describe target-specific relational and bounded C properties with fixed public configuration and documented model assumptions. These are separate from functional standard conformance, arbitrary inputs, other compilers, and full native backend qualification. Do not require automatic repetition of completed registered targets. Use configuration-specific verification if the final accepted release claim requires it.

## 7. Compiled-code and state lifecycle assessment

All five extracted binary observations reference retained executables whose hashes matched the registered digest. In the two recovered SHA3 scalar disassembly observations, state disposal retains calls to the erasure primitive for the two state storage areas and a position reset. The retained erasure primitive includes actual zeroing stores. This corroborates both the functional disposal group and the bounded lifecycle assessment for the recorded scalar build. Broader operation-specific compiled-code semantic review remains distinct from verified extraction and the BINSEC modeled targets; complete it at the exact executable identity. Compiler-specific preservation of erasure for additional supported builds must be independently attributable.

## 8. Qualification gap register

The priorities below are assurance-work priorities, not vulnerability severities. The machine-readable companion register maps each of the 165 stable test records to existing outcomes, exact evidence references, scoped disposition, priority, required action, acceptance criterion and affected dependencies. The following ten grouped obligations avoid redundant campaigns.

| ID | Priority | Qualification obligation |
|---|---|---|
| K03-G01 | High | Native accelerated execution |
| K03-G02 | High | Platform integration and effective flags |
| K03-G03 | Medium | Selected and whole compiled scalar coverage closeout |
| K03-G04 | Medium | Compiled-code semantic and secure-erasure closeout |
| K03-G05 | Medium | Timing evidence applicability and reproducibility |
| K03-G06 | Medium | Bounded formal scope and relational model applicability |
| K03-G07 | Medium | Supported buffer/lifecycle and fuzz evidence |
| K03-G08 | Low | Reference provenance and extension publication |
| K03-G09 | Medium | Optional permutation profile and deployment applicability |
| K03-G10 | Low | Static diagnostic scope and dependency attribution |

### K03-G01 — Native accelerated execution

**Scope:** SHAKE and KMAC parallel APIs; applicable shared Keccak paths under AVX2, AVX-512 and ARM64 NEON/optional SHA3 extensions

**Existing evidence:** All 12 parallel exported groups passed on the scalar fallback. Stage 02 confirmed GCC compile-only x4/x8 selection. Native backend runtime evidence not established in recovered scope.

**Action:** First recover any independently attributable existing native qualification; if absent, add or execute targeted native equivalence, applicable sanitizer and backend coverage qualification on supported CPUs. Treat unsupported runner CPU as unavailable, not a passing result or failure.

**Acceptance criterion:** Actual compiler/backend identity and CPU support recorded; each applicable existing functional group passes against the independent reference with diagnostics and coverage scope retained. No separate AVX1 Keccak SIMD backend is required.

**Dependency impact:** Shared Keccak and parallel consumers; no extension of a scalar acceptance to a native path.


### K03-G02 — Platform integration and effective flags

**Scope:** Current MSVC Windows CMake and Visual Studio profiles, Linux GCC/Clang and native ARM64 supported configurations

**Existing evidence:** Stage 02 source identity, six local GCC compilation profiles; current Visual Studio accelerated labels no longer explicitly select their historical enhanced instruction sets. No current native runtime matrix established by these artifacts.

**Action:** Review existing platform records first. Capture effective compiler flags, preprocessor/backend identity, complete build and applicable test results; correct project settings only if demonstrated necessary and authorized.

**Acceptance criterion:** Each supported configuration has direct build and runtime evidence with actual backend selection. ASan applicable on MSVC; no assumed UBSan support. Distinguish integration from implementation-path coverage.

**Dependency impact:** All four subjects and library integration; do not replace historical scalar source-equivalent evidence.


### K03-G03 — Selected and whole compiled scalar coverage closeout

**Scope:** Four scalar campaigns and native-specific future instrumentation

**Existing evidence:** All five raw gcov records recomputed; four primary files align on GCC 14.2.0 function, line and branch identity. Union 61/61 functions, 3266/3273 lines, 828/1464 branches executed.

**Action:** Review remaining instrumented-path obligations by supported contract and document rationale; use focused valid-interface tests where warranted. Collect native-specific denominators separately. Do not demand artificial 100% branch coverage or count excluded backends.

**Acceptance criterion:** Remaining scalar line/branch obligations dispositioned with evidence or supported-contract rationale; applicable supplemental coverage is measured, not inferred.

**Dependency impact:** Shared implementation evidence; no repeat of executed functional groups solely to raise a percentage.


### K03-G04 — Compiled-code semantic and secure-erasure closeout

**Scope:** Indexed isolated scalar executables and actual future production-profile binaries

**Existing evidence:** Five binary extraction observations, verified executable digests; scalar disposal and erasure semantics corroborated in two SHA3 extractions. Four raw stages remain extracted_review_pending at subject level.

**Action:** Complete the broader semantic review at exact executable identity, covering lifecycle, relevant accesses and compiler preservation of state disposal. Confirm appropriate results for new supported toolchains.

**Acceptance criterion:** Document review disposition per binary and applicable function family; retain scope and distinguish extraction, inspection and relational analysis.

**Dependency impact:** Shared state lifecycle and all dependent constructions; no full compiled-code proof inferred.


### K03-G05 — Timing evidence applicability and reproducibility

**Scope:** 25 scalar production screens, controls, and applicable native/platform profiles

**Existing evidence:** All 33 raw traces have correct hashes and post-filter class counts, terminal and progress records agree; production screens below threshold. Pinned Dudect header externally retrieved and SHA-256 matched. Warm-up percentile calibration is not preserved in the raw trace by design.

**Action:** Retain accepted screening results, add calibration metadata or warm-up state to future evidence. Determine applicable timing targets for changed backend/compiler profiles; use existing matching evidence rather than repeat accepted scalar samples. Review sample sufficiency and repetition policy before any expanded claim.

**Acceptance criterion:** Artifact identities, tool version, class counts, positive/negative controls, public test assumptions, threshold, calibration/replay metadata and scoped outcomes recorded. No universal timing guarantee asserted.

**Dependency impact:** All four subjects; retain positive controls as measurement controls, not production failures.


### K03-G06 — Bounded formal scope and relational model applicability

**Scope:** Registered CBMC and BINSEC targets and supported configuration-specific claims

**Existing evidence:** 25 CBMC and 23 BINSEC production targets verified, all solver/result checks agree; controls qualified; BINSEC exploration completed within recorded model. Existing evidence is scalar and target-bounded.

**Action:** Retain verified targets. Document model, assumptions and dependency contracts; assess whether alternative supported configurations require supplemental bounded/relational assurance. Use scope-appropriate verification rather than requiring a blanket proof of arbitrary input or backend.

**Acceptance criterion:** For each claimed formal scope, exact model and binary identities, configuration, successful completion and applicable assumptions recorded; unsupported or incomplete targets explicitly marked.

**Dependency impact:** Shared primitive and all four constructions; no arbitrary composition or cross-platform proof inferred.


### K03-G07 — Supported buffer/lifecycle and fuzz evidence

**Scope:** Published byte-oriented interfaces, documented state lifecycle and applicable buffer contracts

**Existing evidence:** Recovered deterministic length/fragmentation matrices, eight sanitizer builds, disposal named group and bounded formal targets. No dedicated fuzz record among 165 stable IDs.

**Action:** Establish applicability of documented supported buffer and lifecycle contracts. Recover matching robustness/fuzz qualification if available; otherwise propose bounded defensive regression/fuzz evaluation restricted to supported interfaces and documented valid contracts.

**Acceptance criterion:** Applicable supported-interface robustness evidence, explicit contract disposition and sanitizer result recorded; do not assert support for undocumented behavior.

**Dependency impact:** Shared API semantics; requires approval of new qualification scope, not a demonstrated production repair.


### K03-G08 — Reference provenance and extension publication

**Scope:** FIPS 202/SP 800-185 standard byte-oriented profiles and QSC extensions

**Existing evidence:** 16/16 archived fixture files reconstructed exactly; generator source hashes match; SHA3/SHAKE standard-library crosschecks and cSHAKE/KMAC embedded NIST examples passed. Two additional public KMACXOF sample comparisons passed in the reference model.

**Action:** Preserve source/version and standards references, separate QSC extension and standard claims; optionally add explicit standard KMACXOF named KAT group in future qualification rather than imply new QSC execution. Keep direct-state cSHAKE semantics distinct.

**Acceptance criterion:** Each published claim states standard/extension status, byte-oriented interface and reference scope; all retained fixtures and model identities attributable.

**Dependency impact:** All four reports and master catalogue; no necessity to rerun accepted tests.


### K03-G09 — Optional permutation profile and deployment applicability

**Scope:** Supported nondefault permutation configuration, portable ARM and endian build paths where supported

**Existing evidence:** Historical compact/unrolled 24-round direct tests, stage 02 compile-only optional unrolled dispatch. Other configurations are not covered by the original campaign.

**Action:** Determine supported release configurations and deployment commitments. Recover or qualify only applicable configurations, including dispatch selection and integration where required.

**Acceptance criterion:** Scope-specific accepted, not applicable or deferred status with documented rationale and actual execution where required.

**Dependency impact:** Shared Keccak dependent implementations; no assumption of standard conformance for nonstandard variants.


### K03-G10 — Static diagnostic scope and dependency attribution

**Scope:** Recorded GCC analyzer and linked dependencies

**Existing evidence:** Two SHA3 static observations: positive control emitted one warning, negative control and sha3 source emitted no diagnostics. Other subjects rely on inherited static evidence.

**Action:** Preserve same-source inheritance with scope stated; reconcile existing diagnostic evidence for other linked translation units and platform-specific code as applicable.

**Acceptance criterion:** Document analyzed units, control outcome and compiler configuration, and avoid presenting diagnostic absence as a mathematical safety proof.

**Dependency impact:** Four subjects inherit only the sha3.c analyzer scope; no whole linked-library diagnostic claim.

## 9. Recommended next stage

**KECCAK-FINAL-04 — Targeted repairs and supplemental qualification.** Begin by recovering existing platform/accelerated evidence and reconciling supported deployment profiles. Prioritize actual backend identity for MSVC and existing GCC/Clang/native ARM64 configurations, and native AVX2/AVX-512/NEON qualification where missing. Complete scalar coverage disposition, binary review, reference attribution and formal/timing scope assessment without repeating independently supported scalar configurations. Propose new qualification scope and any demonstrably necessary changes for approval before implementation.

No production source defect or mandatory production repair was established by the evidence checks conducted in this stage. The reports and historical artifacts were not modified. No GitHub workflow was launched, no new sanitizer run was performed, and no new formal proof was executed. Reference regeneration, raw evidence checks, source-coverage recount, trace count reconciliation and selected scalar erasure inspection were actually performed.

## Reference sources

- [FIPS 202 final](https://csrc.nist.gov/pubs/fips/202/final)
- [SP 800-185 final](https://csrc.nist.gov/pubs/sp/800/185/final)
- [NIST cSHAKE examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/cSHAKE_samples.pdf)
- [NIST KMAC examples](https://csrc.nist.gov/csrc/media/projects/cryptographic-standards-and-guidelines/documents/examples/kmac_samples.pdf)
- [NIST KMACXOF examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/KMACXOF_samples.pdf)
- [Pinned Dudect header at the recorded revision](https://github.com/oreparaz/dudect/blob/dc269651fb2567e46755cfb2a13d3875592968b5/src/dudect.h)
- QSA-01E original campaign archives, recovered through KECCAK-FINAL-01; source and declaration/backends reconciled through KECCAK-FINAL-02. Exact historical workflow links, artifact hashes and primary member paths are recorded in the companion JSON.
