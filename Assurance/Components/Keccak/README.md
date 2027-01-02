# Keccak family qualification and assurance evidence

QSC uses one permutation for several different operations. SHA-3 produces a fixed-length digest, SHAKE supplies an output stream, cSHAKE adds customization and KMAC uses a secret key to authenticate a message.

All 2,419 hosted group executions passed across 18 profiles. The four construction totals are parts of this one family result. Read the 10 core and eight supplemental profiles together. The earlier scalar measurements retain their own scope.

[Methods, results and conclusion](../../../Assurance-Reports/Components/Keccak.md) · [Qualification decision](../../../Assurance-Reports/Reviews/StatusReconciliation.md#hashing-derivation-and-randomness)

QRCS Corporation | Engineering Assurance

[Assurance overview](../../README.md) · [Core evidence](Results/Supplemental/README.md) · [Platform qualification](Results/Supplemental/PlatformQualification.md) · [Scalar analytical archive](Results/Primary/QSA-01E/archive-index.json)

## Qualification summary

The QSC Keccak family implements the 24-round Keccak-f[1600] permutation and the SHA-3, SHAKE, cSHAKE and KMAC/KMACXOF constructions. The implementation qualification comprises eighteen successfully executed Linux and Windows compiler and platform profiles, including native x86-64 and ARM64 configurations, portable and unrolled selectors, and actual Visual Studio project libraries. The scalar analytical campaign provides independent reference, coverage, timing, bounded C-model and relational machine-code evidence.

| Qualification measure | Recorded result |
|---|---:|
| Hosted compiler and platform profiles | 18/18 |
| Hosted profile/mode combinations | 41 |
| Named group executions | 2,419/2,419 PASS |
| Release / sanitizer / coverage groups | 1,062 / 1,062 / 295 |
| Original scalar deterministic case executions | 34,558 |
| Distinct registered scalar test IDs | 165 |
| Indexed scalar executions | 231 |
| Scalar timing targets / raw observations | 25 / 24,994,500 |
| CBMC targets / successful property-check outcomes | 25 / 123,990 |
| BINSEC relational targets | 23 |
| Linux full-library integration smoke builds | 14/14 |
| Reported sanitizer diagnostics in accepted hosted execution | 0 |

These measures distinguish test identifiers, case executions, profile-specific group executions, statistical observations and bounded-model property checks. The separate local supplemental campaign completed 472/472 groups.

## 1. Technology and implementation

Keccak-f[1600] operates on a 1,600-bit state of twenty-five 64-bit lanes; its 24 rounds apply theta, rho, pi, chi and iota. SHA-3 uses fixed-length digest output, SHAKE provides extendable output, cSHAKE supports function-name and customization domain separation, and KMAC uses keyed cSHAKE framing for fixed-length authentication and extendable-output applications. The applicable standardized modes are assessed against FIPS 202 and SP 800-185; QSC-specific extensions are identified separately.

| Construction | Evaluated implementation and reference scope |
|---|---|
| [SHA-3 and Keccak-f[1600]](../SHA3/README.md) | SHA3-256/512, QSC SHA3-128 extension; compact and unrolled permutation, one-shot, incremental and full-block operations |
| [SHAKE](../SHAKE/README.md) | SHAKE128/256, QSC SHAKE512 extension; absorb/squeeze, continuation and applicable equal-length x4/x8 parallel operations |
| [cSHAKE](../CSHAKE/README.md) | cSHAKE128/256, QSC cSHAKE512 extension; function-name, customization, framing and continuation |
| [KMAC and KMACXOF](../KMAC/README.md) | KMAC128/256 and KMACXOF128/256, QSC 512 extensions; keyed framing, fixed and variable output, applicable parallel fixed-output interfaces |

The family shares implementation in [sha3.c](https://github.com/QRCS-CORP/QSC/blob/e75a1af6fd2ec58b138da176a0e74cfd1d051b4e/Source/QSC/sha3.c) and [sha3.h](https://github.com/QRCS-CORP/QSC/blob/e75a1af6fd2ec58b138da176a0e74cfd1d051b4e/Source/QSC/sha3.h); integer and memory utilities provide shared support. Construction-specific reference contracts and qualified dependencies are documented in the individual reports.

## 2. Test methodology and acceptance criteria

| Discipline | Qualification method |
|---|---|
| Functional and reference | Independent digest, XOF, customization and MAC calculations; permutation correspondence; one-shot/incremental, block boundaries, continuation, disposal and supported parallel-lane equivalence |
| Instrumentation | Release-equivalent named-group execution with ASan/UBSan on Linux and ASan on Windows; acceptance requires all expected groups and zero sanitizer diagnostics |
| Coverage | GCC gcov over the exact compiled translation unit, retaining raw function, line and branch denominators |
| Static analysis | GCC analyzer with retained diagnostic output and source identity |
| Timing | Dudect scalar target measurements, recorded fixture classes, public lengths, batch settings, seeds, and discriminating synthetic controls |
| Bounded C-model verification | CBMC 6.8.0 over specified buffers, public lengths, arbitrary data/state and explicit unwinding, memory and arithmetic properties |
| Relational binary verification | BINSEC 0.11.3 over exact scalar binaries, entry points, initialized models and symbolic input classes |
| Compiled lifecycle and backend | Selected linked Linux x64 instruction inspection, MSVC COFF objects and ARM64 relocation observations; native instruction and project-library linkage checks |
| Integration | Full Linux CMake Release build and registered smoke test; Windows production MSBuild library and matching-ISA isolated sanitizer objects |

For the scalar timing protocol, the registered detection threshold is absolute Welch t = 10, with up to 21 batches of 50,000 requested measurements per target and one warm-up batch. Construction-specific settings, controls, binary identities, and model bounds are linked in the four component reports. The statistical campaign records 18,568,861 selected observations and maximum terminal absolute t-statistic 3.730848; the largest printed progress absolute t-statistic was 4.29. The reported production targets remained below the detection threshold. The formal campaigns separately retain 24 distinct verification control IDs and 28 control executions.

## 3. Execution environment

| Campaign | Exact revision | Qualified environments |
|---|---|---|
| Scalar analytical | [9f152147](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880) | Linux x86-64 GCC 14.2.0 scalar |
| Hosted core | [867b83da](https://github.com/QRCS-CORP/QSC/commit/867b83da22e208113b409a0ec67adbc2f5f97fdf) | Linux GCC and Clang x86-64 AVX2/AVX512; Clang x86-64 baseline; GCC and Clang ARM64 NEON; Windows MSVC baseline/AVX2/AVX512 |
| Hosted platform | [e75a1af6](https://github.com/QRCS-CORP/QSC/commit/e75a1af6fd2ec58b138da176a0e74cfd1d051b4e) | GCC x86-64 unrolled; GCC and Clang ARM64 SHA3-extension and portable variants; Windows MSBuild AVX, AVX2, AVX512 |

The native matrix uses GCC 14.2.0, Clang 18.1.3 and MSVC 19.52.37032 harness compiler profiles, with actual platform, CPU, object and build identities recorded by each campaign. All three MSBuild configurations linked and executed against their respective QSC project libraries. ARM SHA3-extension object inspection confirms EOR3, BCAX and RAX1; ARM portable selection verifies the documented explicit-intrinsics selector. The [platform report](Results/Supplemental/PlatformQualification.md) includes the release linker maps, compiler-flag acceptance, architecture-symbol inventory and coverage results.

## 4. Results by discipline

### Functional and instrumented qualification

| Component | Scalar deterministic cases | Core hosted | Additional hosted | Total hosted |
|---|---:|---:|---:|---:|
| SHA-3 | 534 | 276/276 | 216/216 | 492/492 |
| SHAKE | 4,704 | 414/414 | 324/324 | 738/738 |
| cSHAKE | 18,228 | 207/207 | 162/162 | 369/369 |
| KMAC/KMACXOF | 11,092 | 460/460 | 360/360 | 820/820 |
| **Total** | **34,558** | **1,357/1,357** | **1,062/1,062** | **2,419/2,419** |

The 59 named groups per build comprise twelve SHA-3, eighteen SHAKE, nine cSHAKE and twenty KMAC groups. Every accepted hosted group passed. [Core execution](https://github.com/QRCS-CORP/QSC/actions/runs/50665139699) · [Platform execution](https://github.com/QRCS-CORP/QSC/actions/runs/50681641891).

### Coverage

| Shared compiled sha3.c inventory | Functions | Lines | Branch outcomes taken |
|---|---:|---:|---:|
| GCC scalar | 61/61 (100.00%) | 3,266/3,273 (99.79%) | 828/1,464 (56.56%) |
| GCC x86-64 AVX2 | 69/69 (100.00%) | 3,727/3,735 (99.79%) | 922/1,584 (58.21%) |
| GCC x86-64 AVX512 | 76/76 (100.00%) | 4,351/4,360 (99.79%) | 1,032/1,736 (59.45%) |
| GCC ARM64 NEON | 69/69 (100.00%) | 3,542/3,549 (99.80%) | 851/1,488 (57.19%) |
| GCC ARM64 SHA3 extension | 69/69 (100.00%) | 3,328/3,335 (99.79%) | 856/1,496 (57.22%) |
| GCC ARM64 portable | 61/61 (100.00%) | 3,266/3,273 (99.79%) | 828/1,464 (56.56%) |

Every compiled function was reached in each of the six measured inventories; line coverage is approximately 99.8% across all six. The separate compiled denominators reflect backend-specific implementation paths. Component-specific selected-function counts are retained in their coverage registers.

### Statistical and formal analysis

| Component | Timing targets | CBMC targets | BINSEC targets | Scalar selected lines |
|---|---:|---:|---:|---:|
| SHA-3 | 4 | 4 | 2 | 2,477/2,480 |
| SHAKE | 7 | 7 | 7 | 285/286 |
| cSHAKE | 6 | 6 | 6 | 132/132 |
| KMAC/KMACXOF | 8 | 8 | 8 | 336/339 |
| **Total targets** | **25** | **25** | **23** | Shared inventories reported above |

The scalar CBMC campaign reports 123,990 successful property-check outcomes, with allocation, pointer, bounds, arithmetic and unwinding assumptions defined by each model. BINSEC verifies the recorded relational control-flow and address properties of its selected scalar binaries. Exact settings, controls and outcome records are discoverable through the [SHA-3](../SHA3/Analysis/README.md), [SHAKE](../SHAKE/Analysis/README.md), [cSHAKE](../CSHAKE/Analysis/README.md) and [KMAC](../KMAC/Analysis/README.md) assessments.

## 5. Technical assessment

The qualification establishes reference correspondence for the evaluated constructions and state contracts across the eighteen hosted profiles, with all 2,419 named group executions passing and zero reported sanitizer diagnostics. The shared permutation achieves complete measured function reach and approximately 99.8% line coverage in each of the six recorded compiled inventories. Independent scalar timing, bounded-model, relational and selected compiled-code lifecycle analyses corroborate the recorded implementation properties. The ARM native instruction checks and Visual Studio library linkage establish the actual use of their selected implementation configurations.

The engineering assessment accepts the evaluated functional and platform scope. Timing and formal evidence applies to the registered scalar targets and models. Native timing, branch feasibility, dedicated fuzz qualification and broader semantic/formal analysis are separately defined analytical disciplines; their specific dispositions are retained in the [acceptance register](Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json). Component contracts, source identities and matching dependency profiles govern applicability.

## 6. Evidence and reproduction

- [Core supplemental evidence](Results/Supplemental/README.md) and [archive index](Results/Supplemental/archive-index.json): 29 original hosted ZIPs and local supplemental evidence, with verified source and fixture identities and member digests.
- [Additional platform qualification](Results/Supplemental/PlatformQualification.md) and [platform result register](Results/Supplemental/platform-qualification.json): eight independently verified hosted ZIP digests, compiler and object identities, result counts, linker and integration verification.
- [Scalar historical archive](Results/Primary/QSA-01E/archive-index.json), [acceptance manifest](Results/Primary/QSA-01E/summary/manifest.json), [claims](Results/Primary/QSA-01E/claims.json) and [original SHA-256 manifest](Results/Primary/QSA-01E/SHA256SUMS): original campaign ZIPs, exact reproduction snapshots, raw result records, timing traces and binaries.
- [Core acceptance register](Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json) and [supplemental SHA-256 manifest](Results/Supplemental/SHA256SUMS).

The original primary archives and execution records preserve their exact member layout and digests. The global [integrity manifest](../../SHA256SUMS) identifies repository-present evidence.

## Locating the original construction records

The [original scalar summary](Results/Primary/QSA-01E/summary/README.md) uses four paths from the export layout. Its bytes are preserved. In the current catalogue, use the corresponding execution indexes below. The last column counts groups in the later hosted campaign.

| Original subject | Current execution index | Hosted groups passed |
|---|---|---:|
| SHA-3 | [Permutation and digest checks](../SHA3/Results/README.md) | 492 |
| SHAKE | [Output and continuation checks](../SHAKE/Results/README.md) | 738 |
| cSHAKE | [Customization checks](../CSHAKE/Results/README.md) | 369 |
| KMAC | [Authentication checks](../KMAC/Results/README.md) | 820 |

These four subtotals account for the 2,419 hosted group executions. The scalar summary uses its own original counting units.
