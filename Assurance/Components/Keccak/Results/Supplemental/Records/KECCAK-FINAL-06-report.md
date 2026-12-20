# QSC Assurance — Keccak family final analytical acceptance

**Repository:** QRCS-CORP/QSC  
**Campaign:** KECCAK-FINAL-06  
**Disposition:** Accepted within the explicitly qualified scope. Publication and permanent retention of supplemental originals remain pending.

## 1. Executive assessment

SHA3, SHAKE, cSHAKE and KMAC (including KMACXOF) are accepted for the tested byte-oriented constructions, supported interface contracts and ten core execution profiles. The corrected hosted qualification executed all 1,357 expected named group instances successfully. Historical source-equivalent scalar functional, coverage, timing, static, bounded and relational evidence remains accepted within its recorded scope. Local supplemental native and unrolled qualification is retained separately. No production implementation test failure was demonstrated by the initial or corrected hosted runs.

This disposition is an engineering assurance conclusion, not a cryptographic certification or a proof for arbitrary inputs, toolchains, processor configurations or usage. Optional hosted profiles, accelerated Visual Studio configuration identity, and the remaining scope-specific analytical obligations are explicitly reserved below. No production sources, build settings, protected harnesses or historical evidence were modified in this analytical stage.

## 2. Source and configuration reconciliation

| Identity | Git object |
|---|---|
| Historical qualification source commit | `9f152147ba5cec62b443753dad9df3e1886da880` |
| Historical Source tree | `31afbd73ac18045cf89455122bdad7cf5ea879bc` |
| Current and corrected hosted checkout | `867b83da22e208113b409a0ec67adbc2f5f97fdf` |
| Current Source tree | `531d76a3e833d86118f33921566a02800de1e86b` |
| Current root tree | `f56aea161212f6566af9a6d2c8d6efa36d7763ce` |

The prior source audit established that all 15 historical assurance revisions share the historical Source tree and that the ten relevant implementation, dependency and configuration blobs match the current source. The corrected hosted artifact comparison confirms the current tree and the 15 source/configuration file identities. Isolated historical harnesses link sha3.c, intutils.c and memutils.c; additional header and CPU configuration dependencies were reconciled. Current source equivalence preserves the applicability of source-scoped historical findings; compiler and ISA-specific claims are anchored to their actual qualification records.

## 3. Corrected hosted execution

[Corrected run 50665139699](https://github.com/QRCS-CORP/QSC/actions/runs/50665139699) completed its ten core profiles and three MSBuild audits. The planning job and all final profile jobs succeeded. The workflow captured actual compiler versions, flags, CPU feature gates, backend evidence and digests. Linux GCC 14.2.0, Clang 18.1.3 and Windows MSVC 19.52.37032 were observed. The accepted core matrix is:

| Platform / compiler | Profile | Release | Sanitizer | Coverage | Total | Accepted attempt |
|---|---|---:|---:|---:|---:|---:|
| Linux x64 GCC | AVX2 | 59 | 59 | 59 | 177/177 | 1 |
| Linux x64 GCC | AVX512 | 59 | 59 | 59 | 177/177 | 1 |
| Linux x64 Clang | Baseline | 59 | 59 | — | 118/118 | 1 |
| Linux x64 Clang | AVX2 | 59 | 59 | — | 118/118 | 1 |
| Linux x64 Clang | AVX512 | 59 | 59 | — | 118/118 | 2 |
| Linux ARM64 GCC | NEON | 59 | 59 | 59 | 177/177 | 1 |
| Linux ARM64 Clang | NEON | 59 | 59 | — | 118/118 | 1 |
| Windows x64 MSVC | Baseline | 59 | 59 | — | 118/118 | 1 |
| Windows x64 MSVC | AVX2 | 59 | 59 | — | 118/118 | 1 |
| Windows x64 MSVC | AVX512 | 59 | 59 | — | 118/118 | 3 |
| **Total** | **10/10** | **590/590** | **590/590** | **177/177** | **1,357/1,357** | |

Linux sanitizer execution used ASan and UBSan with fatal diagnostics and leak detection enabled (413 groups); MSVC used ASan (177 groups). No sanitizer diagnostic or functional failure was observed in the accepted profiles. The 23 profile/mode combinations comprise 92 component executable runs. Each group represents a named test group, often comprising multiple deterministic subcases; these counts are executions across configurations rather than distinct algorithms or unique assertions.

The [initial run 50662253191](https://github.com/QRCS-CORP/QSC/actions/runs/50662253191) executed 1,285 of 1,357 planned group instances successfully. The remaining 72 were not run because Windows SHA3 harness compilation failed under MSVC secure CRT diagnostics. A narrowly scoped generated test-harness compatibility change resolved the compilation failure while retaining the security compiler settings and original named groups. The current run includes successful execution of all 72 previously unexecuted group instances. The initial incomplete evidence is retained, not counted as a second unique coverage set.

In the corrected run, one Clang AVX512 and two MSVC AVX512 attempts encountered hosts without the required CPU features. Their recorded outcome was unavailable/not executed; none of the 118 planned groups in each unavailable attempt executed. Subsequent compatible hosts passed. These records are not cryptographic failures or passing test executions.

## 4. Component results and construction scope

| Component | Historical stable IDs | Historical indexed executions | Historical registered deterministic subcases | Corrected hosted groups | Result |
|---|---:|---:|---:|---:|---|
| SHA3 | 31 | 46 | 534 | 276/276 | Accepted in scope |
| SHAKE | 47 | 67 | 4,704 | 414/414 | Accepted in scope |
| cSHAKE | 35 | 44 | 18,228 | 207/207 | Accepted in scope |
| KMAC/KMACXOF | 52 | 74 | 11,092 | 460/460 | Accepted in scope |
| **Total** | **165** | **231** | **34,558** | **1,357/1,357** | |

Historical stable IDs and indexed executions include registered controls; the subcase counts are the historical registered deterministic matrix for release and sanitizer, not independently logged per-subcase events. Historical release/sanitizer named group executions total 118. The corrected hosted named group inventory is 12 SHA3, 18 SHAKE, nine cSHAKE and 20 KMAC, executed in each of 23 combinations.

- **SHA3:** Compact and unrolled standard Keccak permutation correspondence; independent digests; supported one-shot, incremental and full-block operations; context disposal.
- **SHAKE:** One-shot and incremental absorb/squeeze, continuation, supported length boundaries and equal-length four/eight-lane equivalence.
- **cSHAKE:** Message, function-name and customization-domain correspondence under the supported byte-oriented interface; output and state continuation; reference matrix.
- **KMAC/KMACXOF:** Standard known-answer tests, fixed-output and XOF correspondence, incremental processing, supported key/customization/output matrices and applicable equal-length fixed-output parallel equivalence.

FIPS 202 applicability is SHA3-256, SHA3-512, SHAKE128 and SHAKE256. SP 800-185 applicability is cSHAKE128/256, KMAC128/256 and KMACXOF128/256. QSC SHA3-128, SHAKE512, cSHAKE512, KMAC512 and KMACXOF512 are QSC extensions and are separately measured against their reference construction. SHA3-224 and SHA3-384 are not exposed by the evaluated interface. The standard 24-round permutation and byte-oriented API are the accepted construction scope; no formal NIST validation is implied. No cSHAKE or KMACXOF parallel export is claimed.

Sixteen deterministic reference fixtures were independently regenerated and matched the historical archived identities. Standard SHA3/SHAKE references were cross-checked with the independent reference implementation; the cSHAKE/KMAC generator was cross-checked against embedded NIST examples. Two additional KMACXOF reference comparisons confirm reference-model correspondence, not additional implementation-test executions. Every accepted core profile regenerated all 16 fixtures and matched their recorded digests (160 fixture verifications).

## 5. Coverage and robustness

| Compiled shared sha3.c inventory | Functions | Lines | Branch observations |
|---|---:|---:|---:|
| Historical GCC scalar | 61/61 (100%) | 3,266/3,273 (99.79%) | 828/1,464 (56.56%) |
| Hosted GCC AVX2 | 69/69 (100%) | 3,727/3,735 (99.79%) | 922/1,584 (58.21%) |
| Hosted GCC AVX512 | 76/76 (100%) | 4,351/4,360 (99.79%) | 1,032/1,736 (59.45%) |
| Hosted GCC ARM64 NEON | 69/69 (100%) | 3,542/3,549 (99.80%) | 851/1,488 (57.19%) |

Raw profile coverage was recomputed from the four component executions for each hosted GCC instrumented configuration; the historical scalar union was separately reconstructed in the prior audit. Denominators reference their own compiled inventory; they must not be combined. The remaining line counts are seven, eight, nine and seven respectively. The remaining branch observations are 636, 662, 704 and 637. They are not demonstrated failures. Full branch feasibility/path disposition has not been established. Deterministic supported-interface boundaries, lifetime behavior and clean sanitizer executions are accepted. Dedicated fuzzing is not established for this campaign.

Dedicated local supplemental evidence comprises 177 AVX2, 177 AVX512 and 118 unrolled group executions, all passed (472/472). These are separate corroborating executions, not additional unique test targets or pooled coverage. Local LeakSanitizer was disabled after a restricted process-inspection attempt; address/undefined-behavior instrumentation remained enabled. Hosted Linux leak detection was enabled. Local unrolled qualification is accepted as local evidence; it does not stand in for an unexecuted hosted profile.

## 6. Historical formal, timing and static evidence

The recovered QSA-01E records comprise 19 original archives and 23 raw result records. Previous forensic verification rechecked 834 artifact digests and 290 primary-member links, with 2,157 evidence assertions and no failed assertions. There are 24 distinct control IDs and 28 indexed control executions. Expected synthetic positive and negative control outcomes establish the relevant measurement/analysis sensitivity; they are not production cipher failures.

| Component | Timing screens | CBMC targets | Successful CBMC property-check outcomes | BINSEC targets |
|---|---:|---:|---:|---:|
| SHA3 | 4 | 4 | 19,080 | 2 |
| SHAKE | 7 | 7 | 34,644 | 7 |
| cSHAKE | 6 | 6 | 30,066 | 6 |
| KMAC | 8 | 8 | 40,200 | 8 |
| **Total** | **25** | **25** | **123,990** | **23** |

The historical timing screens retained 24,994,500 filtered observations, of which 18,568,861 were selected for the recorded test statistics. The largest absolute terminal t-statistic was 3.730848 against the recorded screening threshold of 10; the largest printed progress statistic was 4.29. Thirty-three retained traces were reconciled. One repetition per recorded target and incomplete calibration metadata limit exact statistical replay and inference beyond the tested environment. Accepted as a historical timing screen, not an exhaustive constant-time proof; no new native timing measurements were executed in this campaign.

CBMC outcomes are bounded property-check outcomes under the recorded harness assumptions and constraints. BINSEC results are scoped relational analyses of the recorded compiled targets. They do not establish an unconstrained proof for all inputs or backends. Two historical GCC static analyzer records reported zero source warnings; their expected control outcomes were retained. Static findings apply to the recorded shared implementation scope, not the complete library.

## 7. Compiled state-lifecycle corroboration

Exact artifact identities were inspected using GNU objdump/readelf 2.44. Five linked Linux x64 release executables showed the expected two secure erase calls, position reset and zeroing operations. Three MSVC release COFF object pairs showed the expected erasure relocations, position reset and zeroing operations; these are object-level checks, not a linked-image proof. Two exact ARM64 release objects showed the expected erasure relocation structure; full ARM64 instruction semantics were not reviewed. All corresponding lifecycle test groups executed successfully. Historical scalar disposal evidence remains preserved. These observations corroborate the applicable compiled lifetime behavior; they do not constitute full compiled-code semantic proofs. The per-artifact member identity and scope are included in the consolidated register.

## 8. Platform integration and outstanding qualification

Nine dedicated current-profile CMake integration builds and their registered smoke checks passed, comprising seven Linux profiles and two accelerated MSVC profiles. Effective ISA flags were verified (including MSVC AVX2 and AVX512). The existing [current baseline integration run 50541795142](https://github.com/QRCS-CORP/QSC/actions/runs/50541795142) provides full library/QSCTest baseline compilation and registered smoke evidence on Windows, Linux and macOS; it is not the dedicated 59-group harness or native macOS acceleration qualification.

The three Visual Studio MSBuild audit jobs compiled successfully, but explicit accelerated architecture flags were not observed in the SHA3 compiler invocations for Release-AVX-AESNI, Release-AVX2-AESNI or Release-AVX512-AESNI. The accelerated configuration labels therefore do not constitute accepted native MSBuild qualification. Correctly configured CMake evidence is independent of this issue. No change to the Visual Studio settings was made; a configuration correction and actual runtime qualification would require a separately authorized targeted change if these labels are intended to guarantee accelerated builds.

The workflow was dispatched with core scope. Its three optional hosted profiles (GCC unrolled; GCC ARM-SHA3 extensions; Clang ARM-SHA3 extensions) were not dispatched. Local GCC unrolled execution is already accepted within its own recorded environment. The optional ARM-SHA3 extension configurations remain unqualified here. AVX1 has no separate dedicated Keccak SIMD implementation; native big-endian, Windows ARM64, specialized macOS and nonstandard round configurations are not accepted by this specific evidence set.

## 9. Gap dispositions

| Gap | Decision | Scope |
|---|---|---|
| G01 Native accelerated execution | Accepted — core | Ten qualified native/core configurations; optional paths separately recorded. |
| G02 Integration/effective flags | Accepted — core; incomplete — MSBuild accelerated settings | Verified CMake and baseline integration; compile-only audits do not establish intended MSBuild ISA identity. |
| G03 Coverage | Accepted — measured inventories; deferred — exhaustive disposition | Separate GCC inventories; remaining line/branch obligations not fully dispositioned by path feasibility. |
| G04 Compiled semantics/erase | Accepted — scoped lifecycle corroboration; incomplete — broader semantics | Scalar historic and new linked/object checks; full ARM and Windows linked/broader semantic review remains open. |
| G05 Timing | Accepted — historical screen; deferred — native timing | Measured scalar targets, not arbitrary configurations or full reproducibility. |
| G06 Formal | Accepted — bounded/relational scope; deferred — broader proof | Historical CBMC/BINSEC; no new comprehensive backend/compositional formal proof. |
| G07 Robustness | Accepted — tested supported contracts; deferred — wider fuzz qualification | Deterministic boundaries and sanitizers; no dedicated fuzz record. |
| G08 Reference and standards | Accepted | Independent reference correspondence; standard profiles distinguished from extensions. |
| G09 Optional backends | Accepted — local unrolled; deferred — optional hosted profiles | Three optional hosted configurations not dispatched. |
| G10 Static analysis | Accepted — historical scoped analysis | No whole-library analyzer claim. |

## 10. Evidence integrity, retention and next stage

All 16 corrected hosted original artifact ZIPs (13 completed-job artifacts and three CPU-unavailable records) were downloaded, checked against GitHub's recorded SHA-256 digests and ZIP integrity, and independently reconciled against 1,001 manifest-member hashes. In the initial hosted run, all 13 original artifacts and 971 manifest-member hashes were verified. The corrected results were parsed from logs and reconciled with the named group records, binary identities, feature gates, fixture identities, sanitized run records and the three raw GCC coverage records. Both attempts remain traceable. The 29 original hosted ZIP counts and 1,972 manifest-member checks reflect attempts, not unique tests.

- [Consolidated machine-readable register](KECCAK-FINAL-06-consolidated-register.json) includes source identity, per-group records, effective profile/toolchain details, artifact metadata, checksums, retry history, gap decisions, construction scope, historical summary and lifecycle inspection records.
- [Corrected hosted records](KECCAK-FINAL-06-hosted-records.zip) preserves the original internal manifests, recorded raw logs and JSON/coverage records, artifact metadata, hosted register and lifecycle review. This compact archive does not contain all the original binaries or fixture bytes. The original ZIPs are currently accessible through GitHub artifacts and were downloaded into the working workspace; they have not yet been permanently deposited in the repository.
- The previous recovery packages, analytical reports, gap register, local supplemental evidence and incomplete first-attempt records remain separate and unmodified. Their checked file digests are indexed in the consolidated register.

Permanent retention of the original hosted ZIPs is required before their recorded expiration, beginning 2027-03-20 (initial run 18:19:14 UTC; corrected run 18:45:59 UTC). During KECCAK-FINAL-07, preserve original provenance and manifests, publish the four component summaries, Results and Analysis pages, update the master Assurance catalogue and machine-readable registers, regenerate affected checksums, and validate links and counts. The optional hosted scope and Visual Studio acceleration settings may be qualified separately before extending the accepted scope. The current core evidence supports scope-qualified publication; publication itself has not been performed at this stage.
