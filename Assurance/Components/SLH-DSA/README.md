# SLH-DSA (SPHINCS+) digital signatures assurance and verification evidence

SLH-DSA signs a message and checks the signature with a public key. A correct verifier must also reject inputs that the reference marks invalid.

The 29 jobs passed with 2,394 native cases. Of the 103 public examples, 81 required agreement and 22 required rejection. A correct rejection is a passing observation. Apply the results to the six recorded SHAKE parameter sets.

[Methods, results and conclusion](../../../Assurance-Reports/Components/SLH-DSA.md) · [Qualification decision](../../qualification-status.json#L935)

**Campaign QSA-08B | Scoped implementation qualification complete**

[Master catalogue](../../README.md) · [Test index](Results/README.md) · [Primary evidence](Results/artifacts.json) · [Technical assessment](Analysis/README.md)

## Qualification summary

SLH-DSA digital signatures: 29/29 jobs successful; scoped evidence retained. Evaluated scope: SLH-DSA SHAKE six FIPS 205 parameter sets; QRCS SHAKE-512s extension and four selected compatibility profiles; native scalar, AVX2, AVX-512 and ARM64.

## 1. Technology and implementation

This campaign evaluates the QSC SHAKE implementation of the six FIPS 205 SLH-DSA parameter sets (128s, 128f, 192s, 192f, 256s and 256f), the QRCS SHAKE-512s extension and four configured compatibility profiles. The standard parameter sets cover the public pure-message and supported prehash interfaces. The extension and compatibility interfaces are assessed separately from FIPS 205 fixture correspondence. Native qualification includes scalar, AVX2, AVX-512 and ARM64 implementations.

Qualified production revision: [0b0971465700d73aa1bc27854e97826b07871cbf](https://github.com/QRCS-CORP/QSC/commit/0b0971465700d73aa1bc27854e97826b07871cbf). The primary records identify their individual assurance revisions; the implementation analysis revision is [05fa459bc58777ac3f7212fb7c73f097aed7ebcd](https://github.com/QRCS-CORP/QSC/commit/05fa459bc58777ac3f7212fb7c73f097aed7ebcd).

## 2. Test methodology and acceptance criteria

| Test category | Method and settings |
|---|---|
| Preflight | Protected-source identity, native CPU capabilities, compiler inventory and fixture integrity. |
| Public fixture correspondence | NIST ACVP-Server revision `c719d09ba78c58c8a2083f0967c23fafb2e088bc`; 103 distinct representative SHAKE external-interface fixtures, including explicit security-strength policy rejection. Public corpus source hashes and Git blob identities retained. |
| Native functional regression | 20 profiles; 167 builds across six standard parameter sets, the SHAKE-512s extension and selected compatibility profiles as applicable. Deterministic and randomized signing fixtures, verification and key generation. |
| API lifecycle | Seeded and callback key generation, attached signatures, context boundaries, negative verification, randomness failure and output sentinels. |
| Sanitizers | Eight compiler/platform profiles, GCC/Clang/Apple Clang ASan and UBSan; MSVC ASan; 250 named groups. |
| Static analysis | GCC scalar across six qualified parameter sets; compiler diagnostic records retained. |
| Source coverage | Union of executable source-line identities from six instrumented scalar configurations; inactive SIMD paths are not included. |
| Verification mutation testing | 2,000 instrumented invocations each on scalar and AVX2, using public fixtures. |
| Timing leakage screening | Dudect GCC and Clang scalar SHAKE-128f address PRF and single-input tweakable hash; graduated Welch t-statistic screening, qualified positive/negative controls; two independent executions per compiler. |
| Bounded formal verification | CBMC 6.8.0; scalar SHAKE-128f actual address encoding and keypair copy isolation; unwind 40; qualified positive and negative controls. |
| Binary relational verification | BINSEC 0.11.3; dedicated scalar address serialization executable; synthetic symbolic 32-bit words, controlled runtime dispatch and synthetic thread-local state; qualified controls. |
| Release binary inspection | Available native release disassembly retained; complete semantic reconciliation remains an acceptance obligation. |
| Evidence integrity | Original archive digests and sizes matched, member hashes and supplied internal manifests verified; source, binary and observation identities reconciled. |

See [formal configuration](Configurations/formal.json), [formal profile](Configurations/formal-profile.json), [fixture provenance](Results/fixture-provenance.json) and [publication configuration](Configurations/publication.json).

## 3. Execution environment

### 2.1 Native execution matrix

| Profile category | Configurations | Profiles | Builds |
|---|---|---:|---:|
| Release | GCC scalar/AVX2/AVX-512/ARM64; Clang scalar/AVX2/AVX-512; MSVC scalar/AVX2; Apple Clang ARM64 | 10 | 102 |
| Sanitizer | GCC scalar/AVX2/ARM64; Clang scalar/AVX2; MSVC scalar/AVX2; Apple Clang ARM64 | 8 | 53 |
| Coverage | GCC scalar | 1 | 6 |
| Static analysis | GCC scalar | 1 | 6 |
| **Total** | | **20** | **167** |

All 20 profiles exercise the six standard parameter sets. The SHAKE-512s extension is exercised in 15 profiles; each selected compatibility interface is exercised in eight release profiles. The AVX-512 release and AVX2 sanitizer configurations have a reduced ancillary interface matrix.

## 4. Results by discipline

| Evidence measure | Recorded result |
|---|---:|
| Successful workflow jobs | 29/29 |
| Native functional groups | 694 |
| Native functional cases | 2,394 |
| Sanitizer groups | 250 |
| Sanitizer cases | 930 |
| Static warnings | 0 |
| Distinct applicable public fixtures | 103 |
| Public fixture executions | 2,060 |
| Expected policy rejection executions | 440 |
| Verification mutation invocations | 4,000 |
| Timing target observations | 8 |
| Timing target samples | 8,398,152 |
| Timing controls | 8 |
| CBMC verified targets / controls | 2 / 2 |
| BINSEC verified targets / controls | 1 / 2 |
| Release disassembly logs | 80 |
| Stable test identifiers | 52 |
| Indexed observations | 719 |
| Original accepted evidence archives | 29 |
| Superseded host preflight archive | 1 |
| Archive members hashed | 1,924 |
| Internal manifest entries verified | 1,890 |

### 3.1 Workflow execution

| Workflow | Successful jobs | Evidence |
|---|---:|---|
| Native qualification, including preflight | 21/21 | [Run](https://github.com/QRCS-CORP/QSC/actions/runs/49908344266/attempts/2) |
| Timing qualification | 2/2 | [Run](https://github.com/QRCS-CORP/QSC/actions/runs/49908480185) |
| Implementation analysis | 6/6 | [Run](https://github.com/QRCS-CORP/QSC/actions/runs/49933030369) |
| **Total** | **29/29** | |

The accepted profile matrix incorporates the completed Clang AVX-512 execution from the second native attempt. The superseded CPU-capability preflight record is retained separately and is excluded from functional counts.

### 3.2 Functional and public fixture results

| Parameter set | Distinct fixtures | Native public fixture executions | Native case executions |
|---|---:|---:|---:|
| SLH-DSA-SHAKE-128s | 17 | 340 | 380 |
| SLH-DSA-SHAKE-128f | 17 | 340 | 380 |
| SLH-DSA-SHAKE-192s | 17 | 340 | 380 |
| SLH-DSA-SHAKE-192f | 17 | 340 | 380 |
| SLH-DSA-SHAKE-256s | 18 | 360 | 400 |
| SLH-DSA-SHAKE-256f | 17 | 340 | 380 |
| QRCS SHAKE-512s extension | Outside corpus | 0 | 30 |
| Four selected compatibility interfaces | Outside corpus | 0 | 64 |
| **Total** | **103** | **2,060** | **2,394** |

The fixture corpus includes 81 corpus-agreement records and 22 records requiring the defined FIPS 205 security-strength policy rejection; each was executed across 20 profiles. Internal interfaces, SHA2 parameter sets, unsupported prehash algorithms and over-bound messages are outside the selected fixture scope; the exclusion register identifies 18 excluded groups. The reported cases count repeated configurations and named lifecycle groups, not individual cryptographic operations or independently implemented algorithms.

### 3.3 Timing leakage screening

Maximum absolute Welch t-statistics are reported for both original timing qualification and the implementation analysis repetition. Positive controls establish detectable timing variation; negative controls establish the baseline.

| Target or control | GCC initial | Clang initial | GCC analysis | Clang analysis | Outcome |
|---|---:|---:|---:|---:|---:|---|
| Address PRF | 1.966 | 2.346 | 1.582 | 1.877 | No difference detected |
| Single-input tweakable hash | 1.979 | 2.147 | 1.306 | 1.651 | No difference detected |
| Positive control | 2355.333 | 2274.947 | 2370.396 | 1424.262 | Leakage detected as expected |
| Negative control | 1.971 | 1.930 | 2.898 | 1.653 | No difference detected |

Each target and negative-control observation contains 1,049,769 samples; each positive-control observation contains 49,989 samples. These results characterize the timing behaviour of the selected scalar keyed hash operations under the recorded conditions.

### 3.4 Bounded and relational verification

| Target | Engine | Recorded result |
|---|---|---:|
| Address field encoding | CBMC 6.8.0 | 9,988/9,988 properties verified |
| Keypair address copy isolation | CBMC 6.8.0 | 10,211/10,211 properties verified |
| Bounded controls | CBMC 6.8.0 | 2/2 qualified |
| Address serialization, synthetic symbolic words | BINSEC 0.11.3 | 1/1 relational target verified |
| Relational controls | BINSEC 0.11.3 | 2/2 qualified |

The bounded target results comprise 20,199 successful property checks. The relational target concerns address serialization under synthetic symbolic inputs; address fields are normally public. The relational result establishes the address-serialization property for its selected model.

### 3.5 Source coverage and dynamic analysis

| Scalar source module | Covered executable lines | Executable lines | Coverage |
|---|---:|---:|---:|
| SHAKE API | 165 | 175 | 94.29% |
| SHAKE core | 438 | 471 | 92.99% |
| **Combined API and core** | **603** | **646** | **93.34%** |

Coverage denotes the union of line identities across six instrumented standard parameter-set builds. The [coverage register](Results/coverage.json) retains the individual dependency and harness module observations separately. The eight sanitizer profiles completed 250 named groups and 930 cases with zero reported sanitizer failures. GCC static analysis recorded zero warnings. Instrumented verification mutation campaigns completed 4,000 invocations across scalar and AVX2.

## 5. Technical assessment

The source-pinned execution evidence supports scoped implementation qualification of the assessed SLH-DSA SHAKE interfaces, including public fixture correspondence, explicit prehash policy rejection, and native API lifecycle and attached signature groups. Selected bounded address contracts, relational address serialization and keyed-hash timing screens provide additional scoped implementation evidence. The QRCS extension and compatibility interfaces are reported separately from the FIPS 205 fixture results.

Remaining acceptance obligations include complete release binary semantic reconciliation and all-operation leakage analysis, broader API lifecycle and native fault qualification, independent implementation reproduction, and inherited dependency acceptance for matching configurations.

## 6. Evidence and reproduction

| Record | Description |
|---|---|
| [Test index](Results/README.md) | Stable identifiers and indexed observations |
| [Result register](Results/results.json) | Native, timing, formal and mutation execution results |
| [Original evidence archives](Results/artifacts.json) | Original artifact identities, digests, selection status and member hashes |
| [Execution records](Results/Executions/) | Source-pinned commands, settings, results and raw artifact links |
| [Fixture provenance](Results/fixture-provenance.json) | ACVP corpus revision, sources, fixture selection and exclusions |
| [Public fixture preparation](References/prepare_vectors.py) | Reproduction procedure |
| [Native runner](Runners/qualify.py) and [harness](Harness/slhdsa_vectors.c) | Native profile procedure and test groups |
| [Formal configuration](Configurations/formal.json) | Machine-readable target and control settings |
| [Coverage](Results/coverage.json) | Scalar source-line identities |
| [Claims](Results/claims.json) | Scope-specific recorded properties |
| [Applicability](Results/applicability.json) | Executed and held disciplines |
| [Dependencies](Results/dependency-map.json) | Conditions for inherited property acceptance |
| [Technical assessment](Analysis/README.md) | Recorded findings and remaining acceptance obligations |
| [SHA-256 manifest](SHA256SUMS) | Published component integrity checks |

The original execution ZIP archives are retained under `Results/Archives/`. Primary execution evidence remains authoritative for individual settings, provenance and acceptance status. Four solver tool inventory members outside the supplied internal manifests are independently hashed in the archive register.

[Global integrity manifest](../../SHA256SUMS).
