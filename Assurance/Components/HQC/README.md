# Hamming Quasi-Cyclic (HQC) key encapsulation assurance and verification evidence

**Campaign QSA-17B | Scoped native functional conformance complete**

[Master catalogue](../../README.md) · [Test index](Results/README.md) · [Primary evidence](Results/artifacts.json) · [Technical assessment](Analysis/README.md)

## 1. Qualification scope

This campaign evaluates the QSC implementation of the HQC code-based key encapsulation mechanism, covering HQC-1, HQC-3 and HQC-5 compact-key interfaces. Both compile-time selected generic APIs and explicit parameter-qualified APIs are exercised. Native execution covers reference C and AVX2/PCLMUL HQC implementations on x86-64 and ARM64 host profiles. The AVX-512 host profiles exercise the AVX2/PCLMUL implementation, not a separate native AVX-512 HQC algorithm; ARM64 exercises the reference implementation.

Qualified production revision: [edaab8bed402a08d1c2716492545553abf59afb0](https://github.com/QRCS-CORP/QSC/commit/edaab8bed402a08d1c2716492545553abf59afb0). Assurance revision: [7c58c342dd0036c75b444df2ff394752f26a7e81](https://github.com/QRCS-CORP/QSC/commit/7c58c342dd0036c75b444df2ff394752f26a7e81). No protected production source changes were required.

## 2. Test methodology and configuration

| Test category | Method and settings |
|---|---|
| Preflight | Protected source identity, compiler and architecture inventory, native CPU feature checks, compile-time backend assertions. |
| Seeded known-answer regression | Generic selector-specific deterministic key generation and encapsulation; compact secret-key seed correspondence, SHA3-256 digests of public key, ciphertext and shared secret, and successful decapsulation. Fixtures are QSC-local, not official upstream KAT vectors. |
| Native functional regression | Three builds per profile, one for each generic selector; eight named groups per build. Seeded NIST RNG callback exercises repeated generic key generation, encapsulation and shared-secret agreement. |
| Explicit API regression | Each build exercises all three parameter-qualified APIs, including seeded correctness, compact key handling, selected null-argument validation and implicit rejection. |
| Integrity and rejection | Each generic selector exercises private-key, public-key and ciphertext alteration and different recovered shared secrets under the tested conditions. Rejection is implicit; the API's successful return does not imply equality with the original shared secret. |
| Sanitizers | GCC, Clang and Apple Clang ASan/UBSan, with failure on detected errors; MSVC AddressSanitizer. Linux leak detection enabled in the recorded runner. |
| Evidence integrity | Archive SHA-256 and size compared with artifact metadata; archive members, complete internal manifests, source identities, executed binaries and recorded/logged test groups reconciled. |

See [native runner](Runners/qualify.py), [functional harness](Harness/functional.c), and [publication configuration](Configurations/publication.json).

### 2.1 Native execution matrix

| Profile category | Configurations | Profiles |
|---|---|---:|
| Release | GCC scalar/AVX2/AVX-512/ARM64; Clang scalar/AVX2/AVX-512; MSVC scalar/AVX2; Apple Clang ARM64 | 10 |
| Sanitizer | GCC scalar/AVX2/ARM64; Clang scalar/AVX2; MSVC scalar/AVX2; Apple Clang ARM64 | 8 |
| **Total** | | **18** |

Linux uses GCC 14 and Clang 18, Windows MSVC and macOS Apple Clang. Actual toolchain versions, options and platform inventories are retained in the execution archives.

## 3. Qualification results

| Evidence measure | Recorded result |
|---|---:|
| Successful workflow jobs | 18/18 |
| Successful build configurations | 54 |
| Native functional groups | 432 |
| Sanitizer functional groups | 192 |
| Generic KEM roundtrips | 5,400 |
| Generic KEM roundtrips in sanitizer configurations | 2,400 |
| Stable test identifiers | 8 |
| Indexed observations | 432 |
| Original evidence archives | 18 |
| Archive members hashed | 462 |
| Internal manifest entries verified | 444 |

### 3.1 Workflow execution

| Workflow | Successful jobs | Evidence |
|---|---:|---|
| Native conformance | 18/18 | [Run](https://github.com/QRCS-CORP/QSC/actions/runs/49961472169) |

### 3.2 Named functional results

| Test group | Passing observations | Result |
|---|---:|---|
| [Generic seeded regression](Results/Tests/QSA-HQC-GENERIC-KAT-001.json) | 54 | PASS |
| [Repeated generic operations](Results/Tests/QSA-HQC-GENERIC-FUNC-001.json) | 54 | PASS |
| [HQC-1 explicit API](Results/Tests/QSA-HQC-1-FUNC-001.json) | 54 | PASS |
| [HQC-3 explicit API](Results/Tests/QSA-HQC-3-FUNC-001.json) | 54 | PASS |
| [HQC-5 explicit API](Results/Tests/QSA-HQC-5-FUNC-001.json) | 54 | PASS |
| [Private-key integrity](Results/Tests/QSA-HQC-GENERIC-FUNC-002.json) | 54 | PASS |
| [Public-key integrity](Results/Tests/QSA-HQC-GENERIC-FUNC-003.json) | 54 | PASS |
| [Ciphertext implicit rejection](Results/Tests/QSA-HQC-GENERIC-FUNC-004.json) | 54 | PASS |
| **Total** | **432** | **PASS** |

Each generic selector has 18 build configurations and 144 named group observations. All three explicit APIs are repeated in every build. Counts identify repeated executions rather than distinct KAT vectors or individual assertions. Generic KEM roundtrips include key generation, encapsulation, successful decapsulation and shared-secret comparison.

### 3.3 Serialized interfaces

| Parameter set | Public key (bytes) | Compact private key (bytes) | Ciphertext (bytes) | Shared secret (bytes) |
|---|---:|---:|---:|---:|
| HQC-1 | 2,241 | 32 | 4,433 | 32 |
| HQC-3 | 4,514 | 32 | 8,978 | 32 |
| HQC-5 | 7,237 | 32 | 14,421 | 32 |

These are the QSC interface lengths for the evaluated revision, not an assertion of compatibility with earlier HQC response files.

### 3.4 Dynamic analysis

All eight sanitizer profiles passed the 24 named groups per profile, with zero reported sanitizer failures. Linux and macOS observations cover the exercised ASan/UBSan paths; Windows observations cover MSVC AddressSanitizer. Release and sanitizer counts are not separate unique test identifiers.

## 4. Overall technical assessment

The results establish scoped native functional conformance for HQC-1, HQC-3 and HQC-5 through the tested generic and explicit interfaces. Seeded regression, repeated positive operations, selected negative checks and instrumented execution provide complementary evidence of implementation correctness across the recorded toolchains and architectures.

The QSC-local seeded fixtures demonstrate regression correspondence to the retained implementation digests. Independent upstream KAT and reference comparison, dedicated static analysis and coverage, extended API and lifecycle qualification, concurrency, robustness and native fault testing, timing measurements, bounded formal and relational machine-code verification, semantic review and inherited dependency acceptance remain separate obligations. This campaign does not establish certification, an independent proof of HQC security, or a general constant-time claim.

**Disposition:** scoped native functional conformance complete; extended acceptance held.

## 5. Evidence discovery and reproducibility

| Record | Description |
|---|---|
| [Test index](Results/README.md) | Stable test identifiers and observations |
| [Result register](Results/results.json) | Profile, execution and aggregate results |
| [Original evidence archives](Results/artifacts.json) | Archive identities and verified member hashes |
| [Execution records](Results/Executions/) | Compiler commands, configuration and binary identities |
| [Native runner](Runners/qualify.py) | Source-pinned build and execution procedure |
| [Functional harness](Harness/functional.c) | Named regression groups and backend assertions |
| [Publication configuration](Configurations/publication.json) | Original artifact and job metadata |
| [Claims](Results/claims.json) | Scope-specific implementation properties |
| [Applicability](Results/applicability.json) | Executed and held disciplines |
| [Dependencies](Results/dependency-map.json) | Inherited property acceptance conditions |
| [Technical assessment](Analysis/README.md) | Analytical conclusions and remaining obligations |
| [SHA-256 manifest](SHA256SUMS) | Published evidence integrity checks |

Original execution archives were verified against their recorded digests and are retained in the separate complete qualification evidence package. The repository preserves the extracted primary text records under [Results/Primary](Results/Primary/) and the original artifact URLs and member hashes in [Results/artifacts.json](Results/artifacts.json). GitHub Actions artifact URLs remain subject to retention policy. The primary records are authoritative for provenance, execution settings and acceptance status.
