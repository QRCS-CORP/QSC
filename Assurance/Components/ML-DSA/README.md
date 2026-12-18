# ML-DSA (Dilithium) digital signatures assurance and verification evidence

**Campaign QSA-08A | Scoped evidence integrated; final acceptance held**

**QRCS | Publication revision 1.0 (QSA-PUB-02) | Proposed publication; author approval pending**

[Master catalogue](../../README.md) · [Test index](Results/README.md) · [Primary evidence](Results/artifacts.json) · [Technical assessment](Analysis/README.md)

## 0. Audit-at-a-glance

The evidence supports functional implementation qualification of the tested pure-message ML-DSA interfaces: 29/29 selected workflow jobs completed, 960 native groups and 17,040 native case executions passed, and independent reference correspondence covered 210 distinct applicable public fixtures. The selected polynomial codec timing screens found no timing difference under their decision rule, and bounded source and relational binary checks established narrow codec properties. The retained release disassembly is not a completed semantic review; dependency acceptance, full-service leakage and remaining API/lifecycle obligations are held. No publication-level edit changes the recorded technical acceptance disposition.

## 1. Technology, qualification scope and claim boundaries

This campaign evaluates the QSC implementation of ML-DSA-44, ML-DSA-65 and ML-DSA-87, covering pure-message digital signature APIs in deterministic and hedged signing modes. Qualification includes scalar, AVX2, AVX-512-requested and ARM64 build profiles, independent reference comparisons, dynamic and static analysis, timing measurements and bounded formal verification.

Qualified production revision: [20bf169bd9d64af6b904e633bc97cb7674ca31fa](https://github.com/QRCS-CORP/QSC/commit/20bf169bd9d64af6b904e633bc97cb7674ca31fa). Evidence/assurance revision: [b0a95535a49315dc30f31f823ed97938e63df6ec](https://github.com/QRCS-CORP/QSC/commit/b0a95535a49315dc30f31f823ed97938e63df6ec). Publication baseline: master commit [43e625309faaba8c2cd118dcd23f1c201b3e615d](https://github.com/QRCS-CORP/QSC/commit/43e625309faaba8c2cd118dcd23f1c201b3e615d).

ML-DSA is the module-lattice digital signature algorithm standardized in FIPS 204. It provides message authentication and integrity through key generation, signing and verification; it does not encrypt messages. The parameter sets represent different standardized security profiles and resource costs. The design relies on module-lattice hardness assumptions and SHAKE-based expansion and hashing; implementation qualification is not a new cryptanalytic proof or an independent certification. Deterministic and hedged signing are evaluated through the pure external-message interface with reference-controlled inputs. Production entropy and underlying memory/integer primitives remain inherited obligations. Prehash and internal-mu interfaces are not applicable to the tested API; the campaign is not a general protocol integration or physical side-channel evaluation. See [applicability](Results/applicability.json) and [dependency map](Results/dependency-map.json).

## 2. Test taxonomy and methodology

| Test category | Method and settings |
|---|---|
| Preflight | Campaign configuration and execution prerequisites checked before native qualification. |
| ACVP vector correspondence | NIST ACVP-Server revision `c719d09ba78c58c8a2083f0967c23fafb2e088bc`; 210 applicable distinct fixtures; 405 excluded outside the qualified interface scope. All three parameter sets and both signing modes. |
| Native functional regression | 20 profiles; eight builds per profile covering deterministic and hedged modes, combined parameter-set interfaces and individually selected parameter sets. Each profile executes 48 groups and 852 cases. Combined and individual parameter interfaces exercise equivalent functional contracts. |
| Independent reference | Comparison against dilithium-py using the applicable public fixture corpus on scalar and AVX2 implementations in both signing modes. |
| Sanitizers | Eight compiler/platform profiles, including GCC, Clang, MSVC and Apple Clang; 48 functional groups per profile. |
| Static analysis | GCC scalar analysis across eight build configurations; compiler diagnostic records retained. |
| Source coverage | Union of executable source-line identities across instrumented GCC scalar configurations; not a measurement of inactive SIMD paths. |
| Fuzz testing | 10,000 invocations each on scalar and AVX2 implementations. |
| Timing leakage screening | GCC and Clang scalar eta-packing and eta-roundtrip targets; positive and negative controls; Welch t-statistic screening. Each target observation contains 1,049,769 samples; configured acceptance requires finite maximum absolute t below 10, no detection, at least 1,000,000 samples and at least 400,000 per class. Positive controls must detect a difference at absolute t of at least 10. |
| Bounded formal verification | CBMC 6.8.0; `Extended/polynomial_contract.c`; unwind bound 260; default ML-DSA-87 scalar eta and t1 coefficient roundtrip contracts; positive and negative controls. |
| Binary relational verification | BINSEC 0.11.3; dedicated GCC scalar ML-DSA-87 eta codec executable; secret input `qsa_input`; halt `qsa_ct_done`; depth 1,000,000; timeout 600 seconds; Bitwuzla solver; controlled runtime dispatch and synthetic TLS state. |
| Release binary inspection | Disassembly retained for ten release profiles, eight build logs per profile; semantic review remains pending. |
| Supplemental performance | Six groups covering three parameter sets on scalar and AVX2; 384 operations per group. |
| Evidence integrity | Archive and member hashing, internal manifest verification and indexed observation records. |

See [campaign configuration](Configurations/campaign.json), [formal configuration](Configurations/formal.json), [native runner](Runners/qualify.py), [vector harness](Harness/mldsa_vectors.c), [reference preparation](References/prepare_vectors.py), [independent reference preparation](Extended/prepare_independent.py), [timing evaluator](Extended/timing.py), [fuzz harness](Extended/public_fixture_fuzz.c) and [performance harness](Extended/performance.c). The campaign configuration is the original planning snapshot; its in-progress status and remaining list must not override the integrated results and applicability registers.

## 3. Exact execution matrix

### 3.1 Native profile summary

| Profile category | Configurations | Profiles |
|---|---|---:|
| Release | GCC scalar/AVX2/AVX-512/ARM64; Clang scalar/AVX2/AVX-512; MSVC scalar/AVX2; Apple Clang ARM64 | 10 |
| Sanitizer | GCC scalar/AVX2/ARM64; Clang scalar/AVX2; MSVC scalar/AVX2; Apple Clang ARM64 | 8 |
| Coverage | GCC scalar | 1 |
| Static analysis | GCC scalar | 1 |
| **Total** | | **20** |

### 3.2 Recorded profiles and artifacts

Each native profile has eight build variants: deterministic and hedged signing, each with the combined qualified interface or individually selected ML-DSA-44/65/87. For a given parameter set this yields four groups of builds per profile, not eight. Requested instruction-set flags are not evidence of a distinct algorithm kernel.

| Compiler | Requested backend | Instrumentation | OS / architecture | Recorded compiled backend | Execution record |
|---|---|---|---|---|---|
| gcc | avx2 | release | Linux-7.0.0-1020-azure-x86_64-with-glibc2.39 / x86_64 | avx2 | [17042514854](Results/Executions/17042514854/results.json) |
| msvc | avx2 | release | Windows-2022Server-10.0.20348-SP0 / AMD64 | Not recorded | [17042744470](Results/Executions/17042744470/results.json) |
| clang | avx2 | release | Linux-7.0.0-1018-aws-x86_64-with-glibc2.39 / x86_64 | avx2 | [17043749913](Results/Executions/17043749913/results.json) |
| gcc | avx512 | release | Linux-7.0.0-1018-aws-x86_64-with-glibc2.39 / x86_64 | avx2 | [17043759955](Results/Executions/17043759955/results.json) |
| gcc | scalar | coverage | Linux-7.0.0-1020-azure-x86_64-with-glibc2.39 / x86_64 | reference | [17044208585](Results/Executions/17044208585/results.json) |
| msvc | avx2 | sanitizer | Windows-2022Server-10.0.20348-SP0 / AMD64 | Not recorded | [17044673629](Results/Executions/17044673629/results.json) |
| msvc | scalar | release | Windows-2022Server-10.0.20348-SP0 / AMD64 | Not recorded | [17045105930](Results/Executions/17045105930/results.json) |
| gcc | arm | release | Linux-7.0.0-1020-azure-aarch64-with-glibc2.39 / aarch64 | reference | [17045156239](Results/Executions/17045156239/results.json) |
| apple-clang | arm | sanitizer | macOS-15.8.3-arm64-arm-64bit-Mach-O / arm64 | reference | [17045187176](Results/Executions/17045187176/results.json) |
| clang | avx2 | sanitizer | Linux-7.0.0-1020-azure-x86_64-with-glibc2.39 / x86_64 | avx2 | [17045202280](Results/Executions/17045202280/results.json) |
| gcc | scalar | static | Linux-7.0.0-1018-aws-x86_64-with-glibc2.39 / x86_64 | reference | [17045412730](Results/Executions/17045412730/results.json) |
| gcc | scalar | release | Linux-7.0.0-1020-azure-x86_64-with-glibc2.39 / x86_64 | reference | [17045461535](Results/Executions/17045461535/results.json) |
| msvc | scalar | sanitizer | Windows-2022Server-10.0.20348-SP0 / AMD64 | Not recorded | [17045492186](Results/Executions/17045492186/results.json) |
| gcc | scalar | sanitizer | Linux-7.0.0-1020-azure-x86_64-with-glibc2.39 / x86_64 | reference | [17045600818](Results/Executions/17045600818/results.json) |
| clang | scalar | release | Linux-7.0.0-1018-aws-x86_64-with-glibc2.39 / x86_64 | reference | [17045646761](Results/Executions/17045646761/results.json) |
| apple-clang | arm | release | macOS-15.8.3-arm64-arm-64bit-Mach-O / arm64 | reference | [17045890534](Results/Executions/17045890534/results.json) |
| clang | scalar | sanitizer | Linux-7.0.0-1020-azure-x86_64-with-glibc2.39 / x86_64 | reference | [17046195374](Results/Executions/17046195374/results.json) |
| clang | avx512 | release | Linux-7.0.0-1020-azure-x86_64-with-glibc2.39 / x86_64 | avx2 | [17046350212](Results/Executions/17046350212/results.json) |
| gcc | avx2 | sanitizer | Linux-7.0.0-1018-aws-x86_64-with-glibc2.39 / x86_64 | avx2 | [17046380259](Results/Executions/17046380259/results.json) |
| gcc | arm | sanitizer | Linux-7.0.0-1020-azure-aarch64-with-glibc2.39 / aarch64 | reference | [17046530084](Results/Executions/17046530084/results.json) |

GCC/Clang AVX-512-requested builds report AVX2 compiled backends across all eight selectors; ARM64 profiles report reference backends; MSVC has no compiled-backend annotation. This is platform/build qualification, not evidence of distinct AVX-512 or ARM vector kernel coverage. GCC/Clang native builds use GNU C11 and optimization level O2 (coverage O0); MSVC uses C11 and O2. Sanitized GCC/Clang profiles use address and undefined-behavior instrumentation; MSVC uses address instrumentation. GCC scalar static analysis uses the analyzer and warnings options. Actual command arguments, binary identities, compiler-version log and platform information are retained in each linked execution and archive. Full job identities are in [results.json](Results/results.json).

## 4. Results by discipline

| Evidence measure | Recorded result |
|---|---:|
| Successful workflow jobs | 29/29 |
| Native functional groups | 960 |
| Native functional cases | 17,040 |
| Sanitizer groups | 384 |
| Static warnings | 0 |
| Independent reference executions | 852 |
| Distinct applicable public fixtures | 210 |
| Fuzz invocations | 20,000 |
| Timing target observations | 4 |
| Timing target samples | 4,199,076 |
| Timing controls | 4 |
| CBMC verified targets / controls | 2 / 2 |
| BINSEC verified targets / controls | 1 / 2 |
| Supplemental performance operations | 2,304 |
| Stable test identifiers | 32 |
| Indexed observations | 1,000 |
| Original evidence archives | 29 |
| Archive members hashed | 2,279 |
| Internal manifest entries verified | 2,228 |

### 4.1 Workflow execution

| Workflow | Successful jobs | Evidence |
|---|---:|---|
| Native qualification | 21/21 | [Run](https://github.com/QRCS-CORP/QSC/actions/runs/49895574483) |
| Independent reference | 2/2 | [Run](https://github.com/QRCS-CORP/QSC/actions/runs/49895574453) |
| Implementation analysis | 6/6 | [Run](https://github.com/QRCS-CORP/QSC/actions/runs/49895574647) |
| **Total** | **29/29** | |

### 4.2 Functional and reference results

| Parameter set | Native case executions | Reference executions | Performance operations |
|---|---:|---:|---:|
| ML-DSA-44 | 5,680 | 284 | 768 |
| ML-DSA-65 | 5,680 | 284 | 768 |
| ML-DSA-87 | 5,680 | 284 | 768 |
| **Total** | **17,040** | **852** | **2,304** |

The three ACVP groups per parameter set check seeded key generation, exact signature correspondence and expected verification outcomes. The functional group checks signed-message roundtrip, context boundaries and invalid-input rejection. Each group has 80 recorded observations across the native matrix: 25 key generation, 15 signing, 15 verification and 16 functional cases per observation. Per parameter set the 5,680 native executions comprise 2,000 key generation, 1,200 signing, 1,200 verification and 1,280 functional cases. The [complete test matrix](Results/README.md#2-complete-registered-test-matrix) links all 12 native IDs, independent reference group and performance groups.

Execution counts include repeated configurations and are not counts of distinct fixtures. Independent reference correspondence was established for the 210 applicable distinct public fixtures. The independent result is 852 executions (4 observations × 213 case executions, including functional cases); 210 distinct applicable ACVP fixtures are not the same denominator. The ARM64 Montgomery low-word multiplication repair uses unsigned modular arithmetic; the repaired GCC and Apple Clang sanitizer profiles each completed 48 named groups with zero failures.

### 4.3 Timing leakage screening

Maximum absolute Welch t-statistics are reported below. Positive controls deliberately introduce detectable leakage; negative controls establish the non-leaking baseline for the measurement procedure.

| Target or control | GCC | Clang | Recorded outcome |
|---|---:|---:|---|
| Eta packing | 2.103 | 2.110 | No difference detected |
| Eta roundtrip | 1.372 | 2.040 | No difference detected |
| Positive control | 464.358 | 86.982 | Leakage detected as expected |
| Negative control | 2.276 | 1.890 | No difference detected |

Each target and negative-control observation contains 1,049,769 samples; each positive-control observation contains 49,989 samples. The exact class counts and selected-statistic counts are retained in [eta packing](Results/Tests/QSA-MLDSA-CT-001.json), [eta roundtrip](Results/Tests/QSA-MLDSA-CT-002.json), [positive control](Results/Tests/QSA-MLDSA-CT-CONTROL-001.json) and [negative control](Results/Tests/QSA-MLDSA-CT-CONTROL-002.json). These results support the selected codec operations under the measured conditions, not a universal constant-time claim for ML-DSA signing.

### 4.4 Source-line coverage

| Source file | Covered / executable lines | Coverage |
|---|---:|---:|
| `dilithium.c` | 14 / 29 | 48.3% |
| `dilithium_parameter_impl.h` | 20 / 41 | 48.8% |
| `dilithiumbase.c` | 804 / 851 | 94.5% |
| `intutils.c` | 12 / 323 | 3.7% |
| `memutils.c` | 34 / 293 | 11.6% |
| `sha3.c` | 399 / 3,024 | 13.2% |

The shared dependency figures reflect only execution attributable to this campaign; they are not library-wide coverage measurements. See [coverage record](Results/coverage.json).

### 4.5 Formal and binary verification

| Target | Method | Result |
|---|---|---|
| Eta coefficient roundtrip | CBMC | 7,658 properties successful; zero failed or other |
| T1 coefficient roundtrip | CBMC | 7,658 properties successful; zero failed or other |
| Eta codec composition | BINSEC | Secure within modeled execution |
| CBMC positive / negative controls | CBMC | Expected counterexample / verification |
| BINSEC positive / negative controls | BINSEC | Expected insecure / secure classification |
| Release disassembly | Binary inspection | Retained; semantic review pending |

The positive CBMC control records one expected failed property (7,657 successful of 7,658); this is not an implementation failure. The negative control records all 7,658 successful. See [CBMC eta](Results/Tests/QSA-MLDSA-CBMC-001.json), [CBMC t1](Results/Tests/QSA-MLDSA-CBMC-002.json), [BINSEC target](Results/Tests/QSA-MLDSA-BINSEC-001.json) and [release disassembly](Results/Tests/QSA-MLDSA-BINARY-001.json). The formal results apply to the specified harnesses, bounds, modeled state and compiled targets. They do not constitute a proof of the entire signing implementation.

### 4.6 Fuzzing and performance

| Backend | Fuzz invocations | Performance groups | Performance operations |
|---|---:|---:|---:|
| Scalar | 10,000 | 3 | 1,152 |
| AVX2 | 10,000 | 3 | 1,152 |
| **Total** | **20,000** | **6** | **2,304** |

Both [fuzz campaigns](Results/Tests/QSA-MLDSA-FUZZ-001.json) passed in their recorded scope; this does not establish exhaustive input coverage. Each performance group comprises 128 key generation, 128 signing and 128 verification operations. Performance execution counts are reported separately from latency and throughput; consult the original evidence archives for measured performance records. No unverified latency figures are presented here.

### 4.7 Additional evidence and acceptance distinctions

- [Preflight](Results/Tests/QSA-MLDSA-PREFLIGHT-001.json): one passing provenance observation.
- [Static analysis](Results/Tests/QSA-MLDSA-STATIC-001.json): one completed analysis observation across eight build logs, zero warnings in scope.
- [Coverage record](Results/Tests/QSA-MLDSA-COVERAGE-001.json): 48 retained source coverage members; line coverage is not branch or function coverage.
- [All registered tests](Results/README.md#2-complete-registered-test-matrix): 32 IDs, 1,000 observations; no unexpected failed functional group in the selected records. The analysis workflow selected attempt 2; current retained artifacts include attempt 1 outputs. See the full archive register, not CI success alone, for selection.
- [Integrity register](Results/artifacts.json): 29 current archives, 2,279 member hashes and 2,228 verified internal manifest entries as recorded; preflight has no internal manifest entries. These are historical verification totals, not a fresh rehash of ZIP bytes.

## 5. Security and engineering analysis

The campaign establishes scoped implementation qualification for the QSC ML-DSA pure-message interfaces across the tested parameter sets, signing modes and execution profiles. Native regression, independent reference correspondence and sanitizer results provide complementary evidence of functional correctness and implementation portability. Static analysis recorded zero warnings in its configured scope.

Timing controls demonstrate that the measurement procedure detected the intentionally leaking controls. Neither selected eta codec target exhibited a detected timing difference under the recorded conditions. Bounded CBMC contracts and BINSEC relational verification strengthen the evidence for the selected polynomial codec operations, but do not establish complete signing-path leakage resistance.

The convergent evidence supports the tested signing and verification behavior and selected representation invariants. It does not settle complete machine-code semantic equivalence, all signing-path leakage, the security of production randomness or all lifecycle contracts. The recorded coverage includes 47 unexecuted instrumented lines of dilithiumbase.c and does not quantify uninstrumented or inactive code. Full-service leakage analysis, inherited dependencies and broader lifecycle requirements require separate closure evidence.

## 6. Final assessment

### Final technical security assessment

ML-DSA is a coherent standardized module-lattice signature construction; the QSC campaign materially supports its implementation correctness for the tested external-message APIs. The reference comparisons, native regression and sanitizer groups support correct operation and rejection semantics within the exercised profiles. The selected timing and bounded/relational verification results provide additional security-engineering evidence at polynomial-codec scope. They are not a demonstration of complete signing-path confidentiality, resistance to all local or physical side channels, or a numerical classical/quantum security-strength certification. Exact algorithmic strength is conditional on the standardized parameter assumptions; production deployment additionally depends on appropriate entropy, SHAKE and utility behavior, secure key lifecycle and configuration equivalence. See [claims](Results/claims.json), [applicability](Results/applicability.json) and the [technical assessment](Analysis/README.md).

**Disposition:** scoped implementation qualification evidence integrated; final acceptance held. The evidence supports the stated implementation claims within the recorded configurations and test boundaries. It does not establish independent certification, universal side-channel resistance or unrestricted formal correctness.

## 7. Evidence discovery and reproducibility

| Record | Purpose |
|---|---|
| [Test index](Results/README.md) | Stable test identifiers and evidence navigation |
| [Results](Results/results.json) | Indexed execution observations |
| [Artifacts](Results/artifacts.json) | Original archives and evidence provenance |
| [Coverage](Results/coverage.json) | Source-line coverage records |
| [Claims](Results/claims.json) | Claim-specific acceptance boundaries |
| [Applicability](Results/applicability.json) | Applicable and excluded test scope |
| [Dependency map](Results/dependency-map.json) | Inherited assurance dependencies |
| [Technical assessment](Analysis/README.md) | Detailed analytical conclusions |
| [SHA-256 manifest](SHA256SUMS) | Published evidence integrity checks |

The original execution archives are retained under [Results/Archives](Results/Archives/). Follow a claim to its supporting test IDs in results.json; follow each observation's archive/member and provenance to the archive register and member digest. The [worked examples](Results/README.md#5-worked-evidence-navigation) illustrate this for native, timing, CBMC and BINSEC evidence. The [archive table](Results/README.md#4-retained-primary-archives) also identifies extracted execution JSON when available. Reproduce the recorded build via the original workflow and source/assurance revisions; exact command arguments and binary hashes are in the execution JSON rather than a newly invented generic rebuild command.

## 8. Open obligations

| Publication tracking ID | Affected claim / scope | Present state and closure evidence |
|---|---|---|
| PUB-MLDSA-01 | QSA-08A-BINARY; full_interprocedural_semantic | Held; complete reviewed semantic reconciliation of release binaries and relevant dispatch targets, including actual backend identity. |
| PUB-MLDSA-02 | transitive_dependencies | Held; accept matching SHAKE, utilities and SecureRandom properties, source, configuration and lifecycle conditions. |
| PUB-MLDSA-03 | QSA-08A-TIMING, QSA-08A-BINSEC; full_service_leakage | Held; complete targeted leakage evaluation at full signing/service scope, beyond the selected codec. |
| PUB-MLDSA-04 | QSA-08A-FUNCTIONAL; remaining targeted API/lifecycle | Held; establish remaining API/lifecycle obligations with scoped evidence and review. |
| PUB-MLDSA-05 | Publication and formal acceptance | Author/owner approval pending; reconcile corporate publication and acceptance requirements without changing historical dispositions. |

These publication tracking IDs are explanatory labels, not new registered tests or formal claims.
