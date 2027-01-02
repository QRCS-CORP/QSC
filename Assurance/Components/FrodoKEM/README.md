# FrodoKEM key encapsulation assurance and verification evidence

FrodoKEM establishes a shared secret through key encapsulation. The native checks compared digests of the key pair, ciphertext and shared secret with the corresponding reference record.

The three salted SHAKE variants completed 18 native jobs and 3,294 reference record executions. Native functional qualification is complete. Extended technical acceptance remains open.

[Methods, results and conclusion](../../../Assurance-Reports/Components/FrodoKEM.md) · [Qualification decision](../../qualification-status.json#L871)

**Campaign QSA-07B | Scoped native functional conformance complete**

[Master catalogue](../../README.md) · [Test index](Results/README.md) · [Primary evidence](Results/artifacts.json) · [Technical assessment](Analysis/README.md)

## Qualification summary

FrodoKEM key encapsulation: 18/18 native jobs successful; functional and instrumented reference qualification complete. Evaluated scope: FrodoKEM-640/976/1344-SHAKE qualified and generic APIs; scalar, AVX2, AVX-512 and ARM64.

## 1. Technology and implementation

This campaign evaluates the QSC implementation of FrodoKEM-640-SHAKE, FrodoKEM-976-SHAKE and FrodoKEM-1344-SHAKE, covering parameter-qualified key generation, encapsulation and decapsulation and the compile-time selected generic interfaces. Native release and instrumented execution includes scalar, AVX2, AVX-512 and ARM64 implementations. The assessed configurations use the salted SHAKE variants; AES variants are outside the scope.

Qualified production revision: [0b0971465700d73aa1bc27854e97826b07871cbf](https://github.com/QRCS-CORP/QSC/commit/0b0971465700d73aa1bc27854e97826b07871cbf). Assurance revision: [f295ee0dce36a2c336673f4f4149ae2ef2aee210](https://github.com/QRCS-CORP/QSC/commit/f295ee0dce36a2c336673f4f4149ae2ef2aee210). No production source changes were required for this campaign.

## 2. Test methodology and acceptance criteria

| Test category | Method and settings |
|---|---|
| Preflight | Protected-source identity, compiler and target architecture inventory; Linux native instruction availability checked before execution. |
| Reference-derived known-answer correspondence | Existing QSC fixture digests from the Microsoft PQCrypto-LWEKE reference corpus, revision `a2f9dec8917ccc3464b3378d46b140fa7353320d`; deterministic NIST DRBG initialized with bytes 0 through 47. The source-pinned KAT declarations and helpers are isolated from unrelated QSCTest routines. |
| Native functional regression | Ten release profiles; 100 records per parameter set through qualified interfaces and one count-zero record per parameter set through generic interfaces. Three builds and six named groups per profile. |
| Serialized sizes and buffer integrity | Compile-time size assertions, valid encapsulation/decapsulation correspondence and buffer-guard checks exercised by the functional harness. |
| Sanitizers | Eight native profiles, ten reference-derived records per parameter set and three generic count-zero records per profile. GCC, Clang and Apple Clang ASan/UBSan; MSVC ASan. Sanitizer errors terminate the qualifying execution. |
| Evidence integrity | Original archive SHA-256 and size checked against artifact metadata; member hashes, internal manifests, executed binary hashes, named group results and source identity reconciled. |

See [native runner](Runners/qualify.py), [functional harness](Harness/functional.c) and [publication configuration](Configurations/publication.json) for machine-readable settings and provenance.

## 3. Execution environment

### 2.1 Native execution matrix

| Profile category | Configurations | Profiles |
|---|---|---:|
| Release | GCC scalar/AVX2/AVX-512/ARM64; Clang scalar/AVX2/AVX-512; MSVC scalar/AVX2; Apple Clang ARM64 | 10 |
| Sanitizer | GCC scalar/AVX2/ARM64; Clang scalar/AVX2; MSVC scalar/AVX2; Apple Clang ARM64 | 8 |
| **Total** | | **18** |

## 4. Results by discipline

| Evidence measure | Recorded result |
|---|---:|
| Successful accepted workflow jobs | 18/18 |
| Native release profiles | 10 |
| Native sanitizer profiles | 8 |
| Successful build configurations | 54 |
| Native functional groups | 108 |
| Native functional record executions | 3,294 |
| Sanitizer groups | 48 |
| Sanitizer record executions | 264 |
| Distinct reference-derived records | 300 |
| Stable test identifiers | 4 |
| Indexed observations | 108 |
| Original accepted evidence archives | 18 |
| Superseded host preflight archives | 2 |
| Archive members hashed | 442 |
| Internal manifest entries verified | 422 |

### 3.1 Workflow execution

| Workflow | Successful jobs | Evidence |
|---|---:|---|
| Native qualification | 18/18 | [Accepted run](https://github.com/QRCS-CORP/QSC/actions/runs/49940506409/attempts/2) |
| **Total** | **18/18** | |

The accepted execution set comprises the sixteen successful initial profiles and the two completed AVX-512 profiles from the subsequent attempt. The superseded host checks did not have the required native CPU features and are separately identified in the archive register; they are excluded from functional counts. GCC and Clang AVX-512 completed all six named groups on qualified hardware.

### 3.2 Functional and reference results

| Parameter set | Qualified record executions | Generic record executions | Total |
|---|---:|---:|---:|
| FrodoKEM-640-SHAKE | 1,080 | 18 | 1,098 |
| FrodoKEM-976-SHAKE | 1,080 | 18 | 1,098 |
| FrodoKEM-1344-SHAKE | 1,080 | 18 | 1,098 |
| **Total** | **3,240** | **54** | **3,294** |

All executed groups matched the retained reference-derived SHA3-256 digests for public key, secret key, ciphertext and shared secret as exercised by the source-pinned KAT implementation. Counts identify record executions across repeated configurations; generic records repeat the first record of each parameter set. Raw reference fixture regeneration and an independent implementation comparison are separate acceptance obligations.

### 3.3 Serialized interface correspondence

| Parameter set | Public key (bytes) | Secret key (bytes) | Ciphertext (bytes) | Shared secret (bytes) |
|---|---:|---:|---:|---:|
| FrodoKEM-640-SHAKE | 9,616 | 19,888 | 9,752 | 16 |
| FrodoKEM-976-SHAKE | 15,632 | 31,296 | 15,792 | 24 |
| FrodoKEM-1344-SHAKE | 21,520 | 43,088 | 21,696 | 32 |

### 3.4 Dynamic analysis

All eight sanitizer profiles completed the six named functional groups with zero reported sanitizer failures. ASan/UBSan observations cover the exercised native paths on Linux and macOS; MSVC observations cover AddressSanitizer on Windows. Individual commands, platform inventories, compiler versions, logs and binary identities remain in the original execution archives.

The recorded CPU seconds are per functional group, not independent operation benchmarks or timing leakage observations.

## 5. Technical assessment

The execution evidence supports scoped native functional conformance for all three FrodoKEM-SHAKE parameter sets on the assessed compiler and architecture profiles. Deterministic known-answer correspondence, interface size assertions and the dynamic analysis results establish reproducible implementation evidence for the exercised paths. The production revision and assurance revision are separately identified.

**Remaining acceptance obligations:** independent reference reproduction; static analysis and source coverage; extended API, lifecycle and concurrency qualification; targeted robustness and native fault qualification; timing and bounded formal verification; relational machine-code and interprocedural semantic review; inherited dependency acceptance. These disciplines are not counted as executed in this campaign.

## 6. Evidence and reproduction

| Record | Description |
|---|---|
| [Test index](Results/README.md) | Stable identifiers and links to observations |
| [Result register](Results/results.json) | Profile, execution and aggregate results |
| [Original evidence archives](Results/artifacts.json) | Artifact identities, selection status, archive/member hashes |
| [Execution records](Results/Executions/) | Compiler commands, configuration, log and binary identities |
| [Native runner](Runners/qualify.py) | Source-pinned build and execution procedure |
| [Functional harness](Harness/functional.c) | Named KAT test groups and interface assertions |
| [Publication configuration](Configurations/publication.json) | Original artifact metadata and run provenance |
| [Claims](Results/claims.json) | Scope-specific recorded implementation properties |
| [Applicability](Results/applicability.json) | Executed, held and excluded disciplines |
| [Dependencies](Results/dependency-map.json) | Inherited property acceptance conditions |
| [Technical assessment](Analysis/README.md) | Recorded findings and remaining acceptance obligations |
| [SHA-256 manifest](SHA256SUMS) | Published component integrity checks |

Original execution archives remain retained under `Results/Archives/`. Primary evidence records are authoritative for individual execution settings, measurements, provenance and acceptance status.

[Global integrity manifest](../../SHA256SUMS).
